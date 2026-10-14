import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { AnalysisDetail, AnalysisService, AnalysisSummary, errorMessage } from './analysis.service';

function summary(overrides: Partial<AnalysisSummary> = {}): AnalysisSummary {
  return {
    id: 'a',
    analyzed_at: '2026-10-01T10:00:00',
    sender: 'S <x@a.example>',
    sender_domain: 'a.example',
    subject: 'hi',
    ip: '203.0.113.1',
    spf: 'pass',
    source: 'analysis',
    synthetic: false,
    ...overrides,
  };
}

describe('AnalysisService', () => {
  let service: AnalysisService;
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({ providers: [provideHttpClient(), provideHttpClientTesting()] });
    service = TestBed.inject(AnalysisService);
    http = TestBed.inject(HttpTestingController);
  });

  afterEach(() => http.verify());

  it('loads summaries and derives fact-only stats', () => {
    service.loadAll();
    http.expectOne('/api/analyses').flush([
      summary({ id: '1', spf: 'fail' }),
      summary({ id: '2', spf: 'softfail', synthetic: true }),
      summary({ id: '3', spf: 'pass', sender_domain: 'b.example' }),
      summary({ id: '4', spf: 'pass', sender_domain: null }),
    ]);

    expect(service.summaries().length).toBe(4);
    expect(service.loading()).toBe(false);
    expect(service.stats()).toEqual({ total: 4, domains: 2, spfFailed: 2, synthetic: 1 });
  });

  it('serves repeat loads from cache unless forced', () => {
    service.loadAll();
    http.expectOne('/api/analyses').flush([summary()]);

    service.loadAll();
    http.expectNone('/api/analyses');

    service.loadAll(true);
    http.expectOne('/api/analyses').flush([summary(), summary({ id: 'b' })]);
    expect(service.summaries().length).toBe(2);
  });

  it('exposes the server error message when loading fails', () => {
    service.loadAll();
    http.expectOne('/api/analyses').flush({ error: 'boom' }, { status: 500, statusText: 'Server Error' });

    expect(service.error()).toBe('boom');
    expect(service.loading()).toBe(false);
  });

  it('loads charts and graph once each', () => {
    service.loadCharts();
    service.loadGraph();
    http.expectOne('/api/charts').flush({
      emails_per_domain: { labels: ['a.example'], values: [1] },
      spf_results: [],
      timeline: { labels: [], values: [] },
    });
    http.expectOne('/api/graph').flush({ nodes: [], edges: [] });

    service.loadCharts();
    service.loadGraph();
    http.expectNone('/api/charts');
    http.expectNone('/api/graph');
    expect(service.charts()?.emails_per_domain.labels).toEqual(['a.example']);
    expect(service.graph()).toEqual({ nodes: [], edges: [] });
  });

  it('fetches a detail once per id then serves it from cache', () => {
    const detail = { ...summary(), auth: { spf: 'pass', dkim: 'unknown', dmarc: 'unknown' } } as AnalysisDetail;
    const results: AnalysisDetail[] = [];

    service.loadDetail('a b').subscribe((d) => results.push(d));
    http.expectOne('/api/analyses/a%20b').flush(detail);
    service.loadDetail('a b').subscribe((d) => results.push(d));
    http.expectNone('/api/analyses/a%20b');

    expect(results).toEqual([detail, detail]);
  });

  it('sends pasted text as JSON and refreshes every list afterwards', () => {
    let id = '';
    service.analyze('Subject: hi').subscribe((r) => (id = r._id));

    const post = http.expectOne('/api/analyze');
    expect(post.request.method).toBe('POST');
    expect(post.request.body).toEqual({ raw_email: 'Subject: hi' });
    post.flush({ _id: 'pasted_1', _saved_to: 'x' });

    http.expectOne('/api/analyses').flush([]);
    http.expectOne('/api/charts').flush({
      emails_per_domain: { labels: [], values: [] },
      spf_results: [],
      timeline: { labels: [], values: [] },
    });
    http.expectOne('/api/graph').flush({ nodes: [], edges: [] });
    expect(id).toBe('pasted_1');
  });

  it('sends an uploaded file as multipart form data', () => {
    const file = new File(['Subject: hi'], 'suspicious.eml');
    service.analyze(file).subscribe();

    const post = http.expectOne('/api/analyze');
    expect(post.request.body instanceof FormData).toBe(true);
    expect((post.request.body as FormData).get('file')).toBeTruthy();
    post.flush({ _id: 'suspicious', _saved_to: 'x' });
    http.match(() => true).forEach((req) => req.flush(req.request.url.endsWith('graph') ? { nodes: [], edges: [] } : []));
  });

  it('clears cached details after a refresh so re-analysed ids are not stale', () => {
    const detail = { ...summary(), auth: { spf: 'pass', dkim: 'unknown', dmarc: 'unknown' } } as AnalysisDetail;
    service.loadDetail('a').subscribe();
    http.expectOne('/api/analyses/a').flush(detail);

    service.refreshAll();
    http.match(() => true).forEach((req) => req.flush(req.request.url.endsWith('graph') ? { nodes: [], edges: [] } : []));

    service.loadDetail('a').subscribe();
    http.expectOne('/api/analyses/a').flush(detail);
  });
});

describe('errorMessage', () => {
  it('prefers the API error text, then the exception message, then the fallback', () => {
    expect(errorMessage({ error: { error: 'api says no' }, message: 'http failure' })).toBe('api says no');
    expect(errorMessage({ message: 'http failure' })).toBe('http failure');
    expect(errorMessage({}, 'fallback')).toBe('fallback');
    expect(errorMessage(null)).toBe('Request failed');
  });
});
