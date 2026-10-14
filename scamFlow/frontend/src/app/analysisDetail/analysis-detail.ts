import { Component, inject, input } from '@angular/core';
import { DatePipe, UpperCasePipe } from '@angular/common';
import { toObservable, toSignal } from '@angular/core/rxjs-interop';
import { RouterLink } from '@angular/router';
import { catchError, map, of, startWith, switchMap } from 'rxjs';
import {
  AnalysisDetail, AnalysisService, SectionKey, errorMessage,
} from '../services/analysis.service';
import { ReportSectionComponent } from '../shared/report-section';

type DetailState =
  | { status: 'loading' }
  | { status: 'error'; message: string }
  | { status: 'ready'; detail: AnalysisDetail };

@Component({
  selector: 'app-analysis-detail',
  imports: [RouterLink, DatePipe, UpperCasePipe, ReportSectionComponent],
  templateUrl: './analysis-detail.ng.html',
  styleUrl: './analysis-detail.css',
})
export class AnalysisDetailComponent {
  private service = inject(AnalysisService);

  // Bound from the :id route parameter (withComponentInputBinding).
  readonly id = input.required<string>();

  readonly sections: { id: string; title: string; key: SectionKey }[] = [
    { id: 'parsed', title: 'Parsed headers', key: 'parsed' },
    { id: 'dns', title: 'DNS', key: 'dns' },
    { id: 'reverse-dns', title: 'Reverse DNS', key: 'reverse_dns' },
    { id: 'ip-enrichment', title: 'IP enrichment', key: 'ip_enrichment' },
    { id: 'abuse-check', title: 'Abuse check', key: 'abuse_check' },
    { id: 'geolocation', title: 'Geolocation', key: 'geolocation' },
    { id: 'whois', title: 'WHOIS', key: 'whois' },
    { id: 'safe-browsing', title: 'Safe Browsing', key: 'safe_browsing' },
    { id: 'campaign', title: 'Campaign frequency', key: 'campaign' },
  ];

  readonly authKeys = ['spf', 'dkim', 'dmarc'] as const;

  readonly state = toSignal(
    toObservable(this.id).pipe(
      switchMap((id) =>
        this.service.loadDetail(id).pipe(
          map((detail): DetailState => ({ status: 'ready', detail })),
          startWith<DetailState>({ status: 'loading' }),
          catchError((err) =>
            of<DetailState>({ status: 'error', message: errorMessage(err, 'Failed to load analysis') })
          ),
        )
      ),
    ),
    { initialValue: { status: 'loading' } as DetailState },
  );

  jump(sectionId: string): void {
    document.getElementById(sectionId)?.scrollIntoView({ behavior: 'smooth' });
  }
}
