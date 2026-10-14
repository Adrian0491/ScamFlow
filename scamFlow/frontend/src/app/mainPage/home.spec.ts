import { Component, input } from '@angular/core';
import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { Router, provideRouter } from '@angular/router';
import { AnalysisSummary } from '../services/analysis.service';
import { EchartComponent } from '../shared/echart';
import { RelationshipGraphComponent } from '../shared/relationship-graph';
import { HomeComponent } from './home';

// jsdom has no canvas, so the real chart components are swapped for inert stand-ins.
@Component({ selector: 'app-echart', template: '<span class="stub-chart"></span>' })
class StubEchart {
  readonly option = input<unknown>();
  readonly label = input('');
}

@Component({ selector: 'app-relationship-graph', template: '<span class="stub-graph"></span>' })
class StubGraph {
  readonly data = input<unknown>();
}

const rows: AnalysisSummary[] = [
  {
    id: 'one', analyzed_at: '2026-10-02T10:00:00', sender: 'A <a@a.example>', sender_domain: 'a.example',
    subject: 'Verify your account', ip: '203.0.113.1', spf: 'fail', source: 'fixture', synthetic: true,
  },
  {
    id: 'two', analyzed_at: '2026-10-01T10:00:00', sender: 'B <b@b.example>', sender_domain: 'b.example',
    subject: null, ip: null, spf: 'pass', source: 'analysis', synthetic: false,
  },
];

describe('HomeComponent', () => {
  let http: HttpTestingController;

  beforeEach(async () => {
    TestBed.configureTestingModule({
      imports: [HomeComponent],
      providers: [provideRouter([]), provideHttpClient(), provideHttpClientTesting()],
    });
    TestBed.overrideComponent(HomeComponent, {
      remove: { imports: [EchartComponent, RelationshipGraphComponent] },
      add: { imports: [StubEchart, StubGraph] },
    });
    http = TestBed.inject(HttpTestingController);
  });

  function load(charts = true) {
    const fixture = TestBed.createComponent(HomeComponent);
    fixture.detectChanges();
    http.expectOne('/api/analyses').flush(rows);
    http.expectOne('/api/charts').flush(
      charts
        ? {
            emails_per_domain: { labels: ['a.example'], values: [1] },
            spf_results: [{ name: 'fail', value: 1 }],
            timeline: { labels: ['2026-10-01'], values: [1] },
          }
        : {
            emails_per_domain: { labels: [], values: [] },
            spf_results: [],
            timeline: { labels: [], values: [] },
          },
    );
    http.expectOne('/api/graph').flush({
      nodes: charts ? [{ id: 'domain:a.example', label: 'a.example', kind: 'domain', count: 1 }] : [],
      edges: [],
    });
    fixture.detectChanges();
    return fixture;
  }

  it('shows fact-only stats and one table row per analysis', async () => {
    const fixture = load();
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;

    expect(Array.from(el.querySelectorAll('.stat .value')).map((n) => n.textContent)).toEqual(['2', '2', '1', '1']);
    expect(el.querySelectorAll('tbody tr').length).toBe(2);
    expect(el.querySelector('.badge.synthetic')?.textContent).toBe('synthetic');
  });

  it('links each analysis to its detail page and falls back to the id without a subject', async () => {
    const fixture = load();
    await fixture.whenStable();
    const links = Array.from((fixture.nativeElement as HTMLElement).querySelectorAll('tbody a'));

    expect(links.map((a) => a.getAttribute('href'))).toEqual(['/analyses/one', '/analyses/two']);
    expect(links.map((a) => a.textContent)).toEqual(['Verify your account', 'two']);
  });

  it('renders the three charts and the graph when data exists', async () => {
    const fixture = load();
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;

    expect(el.querySelectorAll('.stub-chart').length).toBe(3);
    expect(el.querySelectorAll('.stub-graph').length).toBe(1);
  });

  it('shows empty-state text instead of charts when there is nothing to plot', async () => {
    const fixture = load(false);
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;

    expect(el.querySelectorAll('.stub-chart').length).toBe(0);
    expect(el.querySelectorAll('.stub-graph').length).toBe(0);
    expect(el.querySelectorAll('.chart-box .muted').length).toBe(3);
  });

  it('refuses to analyze an empty form', async () => {
    const fixture = load();
    fixture.componentInstance.analyze();
    fixture.detectChanges();

    http.expectNone('/api/analyze');
    expect((fixture.nativeElement as HTMLElement).textContent).toContain('Paste an email or choose a file first.');
  });

  it('analyzes pasted text and opens the new analysis', async () => {
    const fixture = load();
    const navigate = vi.spyOn(TestBed.inject(Router), 'navigate').mockResolvedValue(true);
    fixture.componentInstance.rawEmail.set('Subject: hi');

    fixture.componentInstance.analyze();
    const post = http.expectOne('/api/analyze');
    expect(post.request.body).toEqual({ raw_email: 'Subject: hi' });
    post.flush({ _id: 'pasted_1', _saved_to: 'x' });
    http.match(() => true).forEach((req) => req.flush(req.request.url.endsWith('graph') ? { nodes: [], edges: [] } : []));

    expect(navigate).toHaveBeenCalledWith(['/analyses', 'pasted_1']);
    expect(fixture.componentInstance.analyzing()).toBe(false);
  });

  it('shows the API error when analysis fails', async () => {
    const fixture = load();
    fixture.componentInstance.rawEmail.set('Subject: hi');

    fixture.componentInstance.analyze();
    http.expectOne('/api/analyze').flush({ error: 'No email content provided.' }, { status: 400, statusText: 'Bad Request' });
    fixture.detectChanges();

    expect((fixture.nativeElement as HTMLElement).textContent).toContain('No email content provided.');
    expect(fixture.componentInstance.analyzing()).toBe(false);
  });
});
