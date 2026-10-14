import { TestBed } from '@angular/core/testing';
import { ReportSectionComponent, flatten } from './report-section';

describe('flatten', () => {
  it('nests object keys into "Parent · Child" labels', () => {
    expect(flatten({ 'Domain WHOIS': { Registrar: 'Example Registrar' }, Country: 'NL' })).toEqual([
      { label: 'Domain WHOIS · Registrar', text: 'Example Registrar' },
      { label: 'Country', text: 'NL' },
    ]);
  });

  it('turns arrays into lists and empty values into a dash', () => {
    expect(flatten({ Links: ['https://a.example', 'https://b.example'], Empty: [], Missing: null })).toEqual([
      { label: 'Links', list: ['https://a.example', 'https://b.example'] },
      { label: 'Empty', text: '—' },
      { label: 'Missing', text: '—' },
    ]);
  });

  it('serialises objects inside arrays instead of printing [object Object]', () => {
    expect(flatten({ Flagged: [{ url: 'https://x.example' }] })).toEqual([
      { label: 'Flagged', list: ['{"url":"https://x.example"}'] },
    ]);
  });
});

describe('ReportSectionComponent', () => {
  function render(data: Record<string, unknown> | undefined) {
    const fixture = TestBed.createComponent(ReportSectionComponent);
    fixture.componentRef.setInput('sectionId', 'whois');
    fixture.componentRef.setInput('title', 'WHOIS');
    fixture.componentRef.setInput('data', data);
    return fixture;
  }

  beforeEach(() => TestBed.configureTestingModule({ imports: [ReportSectionComponent] }));

  it('renders a titled, anchorable section with key/value rows', async () => {
    const fixture = render({ Registrar: 'Example Registrar', Servers: ['ns1', 'ns2'] });
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;

    expect(el.querySelector('section')?.id).toBe('whois');
    expect(el.querySelector('h2')?.textContent).toBe('WHOIS');
    expect(Array.from(el.querySelectorAll('dt')).map((n) => n.textContent)).toEqual(['Registrar', 'Servers']);
    expect(el.querySelectorAll('li').length).toBe(2);
  });

  it('says so when the output was not collected', async () => {
    const fixture = render(undefined);
    await fixture.whenStable();

    expect((fixture.nativeElement as HTMLElement).textContent).toContain('Not collected for this analysis.');
  });

  it('shows a section-level failure as an error instead of a table', async () => {
    const fixture = render({ Error: 'No API key set' });
    await fixture.whenStable();
    const el = fixture.nativeElement as HTMLElement;

    expect(el.querySelector('.error')?.textContent).toBe('No API key set');
    expect(el.querySelector('dl')).toBeNull();
  });

  it('keeps showing rows when an error sits next to real data', async () => {
    const fixture = render({ Error: 'partial', Registrar: 'Example' });
    await fixture.whenStable();

    expect((fixture.nativeElement as HTMLElement).querySelector('dl')).not.toBeNull();
  });
});
