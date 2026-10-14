import { TestBed } from '@angular/core/testing';
import { provideHttpClient } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import { provideRouter } from '@angular/router';
import { AnalysisDetail } from '../services/analysis.service';
import { AnalysisDetailComponent } from './analysis-detail';

const detail: AnalysisDetail = {
  id: 'one',
  analyzed_at: '2026-10-02T10:00:00',
  sender: 'Acme <alerts@acme.example>',
  sender_domain: 'acme.example',
  subject: 'Verify your account',
  ip: '203.0.113.1',
  spf: 'fail',
  source: 'fixture',
  synthetic: true,
  auth: { spf: 'fail', dkim: 'pass', dmarc: 'unknown' },
  parsed: { From: 'Acme <alerts@acme.example>', Links: ['https://acme.example/login'] },
  dns: { 'A Records': ['203.0.113.1'] },
  abuse_check: { Error: "'data'" },
};

describe('AnalysisDetailComponent', () => {
  let http: HttpTestingController;

  beforeEach(() => {
    TestBed.configureTestingModule({
      imports: [AnalysisDetailComponent],
      providers: [provideRouter([]), provideHttpClient(), provideHttpClientTesting()],
    });
    http = TestBed.inject(HttpTestingController);
  });

  function open(id: string) {
    const fixture = TestBed.createComponent(AnalysisDetailComponent);
    fixture.componentRef.setInput('id', id);
    fixture.detectChanges();
    return fixture;
  }

  it('shows a loading state until the analysis arrives', async () => {
    const fixture = open('one');
    await fixture.whenStable();

    expect((fixture.nativeElement as HTMLElement).textContent).toContain('Loading...');
    http.expectOne('/api/analyses/one').flush(detail);
  });

  it('renders the header, auth results and one subsection per output', async () => {
    const fixture = open('one');
    http.expectOne('/api/analyses/one').flush(detail);
    await fixture.whenStable();
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;

    expect(el.querySelector('h1')?.textContent).toBe('Verify your account');
    expect(el.querySelector('.badge.synthetic')).not.toBeNull();
    expect(Array.from(el.querySelectorAll('.auth .chip')).map((n) => n.textContent)).toEqual(['fail', 'pass', 'unknown']);
    expect(Array.from(el.querySelectorAll('section h2')).map((n) => n.textContent)).toEqual([
      'Parsed headers', 'DNS', 'Reverse DNS', 'IP enrichment', 'Abuse check',
      'Geolocation', 'WHOIS', 'Safe Browsing', 'Campaign frequency',
    ]);
  });

  it('marks outputs that were not collected and surfaces section errors', async () => {
    const fixture = open('one');
    http.expectOne('/api/analyses/one').flush(detail);
    await fixture.whenStable();
    fixture.detectChanges();
    const el = fixture.nativeElement as HTMLElement;

    expect(el.querySelector('#whois')?.textContent).toContain('Not collected for this analysis.');
    expect(el.querySelector('#abuse-check .error')?.textContent).toBe("'data'");
    expect(el.querySelector('#parsed li')?.textContent).toContain('https://acme.example/login');
  });

  it('shows the API message when the analysis does not exist', async () => {
    const fixture = open('nope');
    http.expectOne('/api/analyses/nope').flush({ error: 'Analysis not found.' }, { status: 404, statusText: 'Not Found' });
    await fixture.whenStable();
    fixture.detectChanges();

    expect((fixture.nativeElement as HTMLElement).querySelector('.error')?.textContent).toBe('Analysis not found.');
  });

  it('scrolls to a section from the jump links', async () => {
    const fixture = open('one');
    http.expectOne('/api/analyses/one').flush(detail);
    await fixture.whenStable();
    fixture.detectChanges();
    const target = (fixture.nativeElement as HTMLElement).querySelector('#dns') as HTMLElement;
    target.scrollIntoView = vi.fn();

    fixture.componentInstance.jump('dns');

    expect(target.scrollIntoView).toHaveBeenCalled();
  });
});
