import { Component, OnInit, computed, inject, signal } from '@angular/core';
import { DatePipe } from '@angular/common';
import { Router, RouterLink } from '@angular/router';
import type { EChartsCoreOption } from 'echarts/core';
import { AnalysisService, errorMessage } from '../services/analysis.service';
import { EchartComponent } from '../shared/echart';
import { RelationshipGraphComponent } from '../shared/relationship-graph';
import {
  AUTH_COLORS, CHART_ACCENT, CHART_MUTED, GRAPH_COLORS, axisStyle,
} from '../shared/chart-theme';

@Component({
  selector: 'app-home',
  imports: [RouterLink, DatePipe, EchartComponent, RelationshipGraphComponent],
  templateUrl: './home.ng.html',
  styleUrl: './home.css',
})
export class HomeComponent implements OnInit {
  private service = inject(AnalysisService);
  private router = inject(Router);

  readonly summaries = this.service.summaries;
  readonly stats = this.service.stats;
  readonly loading = this.service.loading;
  readonly error = this.service.error;
  readonly graph = this.service.graph;
  readonly graphKinds = Object.entries(GRAPH_COLORS);

  readonly rawEmail = signal('');
  readonly selectedFile = signal<File | null>(null);
  readonly analyzing = signal(false);
  readonly analyzeError = signal<string | null>(null);

  readonly domainsOption = computed<EChartsCoreOption | null>(() => {
    const data = this.service.charts()?.emails_per_domain;
    if (!data || data.labels.length === 0) return null;
    return {
      grid: { left: 8, right: 24, top: 8, bottom: 8, containLabel: true },
      tooltip: { trigger: 'axis', axisPointer: { type: 'shadow' } },
      xAxis: { type: 'value', minInterval: 1, ...axisStyle },
      yAxis: { type: 'category', data: [...data.labels].reverse(), ...axisStyle },
      series: [{
        type: 'bar',
        data: [...data.values].reverse(),
        itemStyle: { color: CHART_ACCENT },
        barMaxWidth: 22,
      }],
    };
  });

  readonly spfOption = computed<EChartsCoreOption | null>(() => {
    const data = this.service.charts()?.spf_results;
    if (!data || data.length === 0) return null;
    const counts = Object.fromEntries(data.map((d) => [d.name, d.value]));
    return {
      tooltip: { trigger: 'item' },
      legend: {
        bottom: 0,
        textStyle: { color: CHART_MUTED },
        formatter: (name: string) => `${name} (${counts[name]})`,
      },
      series: [{
        type: 'pie',
        radius: ['42%', '68%'],
        center: ['50%', '42%'],
        label: { show: false },
        labelLine: { show: false },
        data: data.map((d) => ({
          name: d.name,
          value: d.value,
          itemStyle: { color: AUTH_COLORS[d.name] ?? AUTH_COLORS['unknown'] },
        })),
      }],
    };
  });

  readonly timelineOption = computed<EChartsCoreOption | null>(() => {
    const data = this.service.charts()?.timeline;
    if (!data || data.labels.length === 0) return null;
    return {
      grid: { left: 8, right: 16, top: 16, bottom: 8, containLabel: true },
      tooltip: { trigger: 'axis' },
      xAxis: { type: 'category', data: data.labels, ...axisStyle },
      yAxis: { type: 'value', minInterval: 1, ...axisStyle },
      series: [{
        type: 'bar',
        data: data.values,
        itemStyle: { color: CHART_ACCENT },
        barMaxWidth: 28,
      }],
    };
  });

  ngOnInit(): void {
    this.service.loadAll();
    this.service.loadCharts();
    this.service.loadGraph();
  }

  onFileChange(event: Event): void {
    const input = event.target as HTMLInputElement;
    this.selectedFile.set(input.files?.[0] ?? null);
  }

  onTextInput(event: Event): void {
    this.rawEmail.set((event.target as HTMLTextAreaElement).value);
  }

  analyze(): void {
    const file = this.selectedFile();
    const text = this.rawEmail().trim();
    if (!file && !text) {
      this.analyzeError.set('Paste an email or choose a file first.');
      return;
    }

    this.analyzing.set(true);
    this.analyzeError.set(null);
    this.service.analyze(file ?? text).subscribe({
      next: (result) => {
        this.analyzing.set(false);
        this.router.navigate(['/analyses', result._id]);
      },
      error: (err) => {
        this.analyzing.set(false);
        this.analyzeError.set(errorMessage(err, 'Analysis failed'));
      },
    });
  }
}
