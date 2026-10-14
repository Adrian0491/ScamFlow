import { Injectable, inject, signal, computed } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable, of, tap } from 'rxjs';

export type AuthResult =
    | 'pass' | 'fail' | 'softfail' | 'neutral' | 'none' | 'temperror' | 'permerror' | 'unknown';

export interface AuthChecks { spf: AuthResult; dkim: AuthResult; dmarc: AuthResult; }

export interface AnalysisSummary {
    id: string;
    analyzed_at: string | null;
    sender: string | null;
    sender_domain: string | null;
    subject: string | null;
    ip: string | null;
    spf: AuthResult;
    source: 'analysis' | 'fixture';
    synthetic: boolean;
}

export type SectionData = Record<string, unknown>;

// One key per pipeline output; each is rendered as its own subsection.
export type SectionKey =
    | 'parsed' | 'dns' | 'reverse_dns' | 'ip_enrichment' | 'abuse_check'
    | 'geolocation' | 'whois' | 'safe_browsing' | 'campaign';

export interface AnalysisDetail extends AnalysisSummary, Partial<Record<SectionKey, SectionData>> {
    auth: AuthChecks;
}

export interface ChartsOverview {
    emails_per_domain: { labels: string[]; values: number[] };
    spf_results: { name: string; value: number }[];
    timeline: { labels: string[]; values: number[] };
}

export type GraphNodeKind = 'domain' | 'ip' | 'asn' | 'link';
export interface GraphNode { id: string; label: string; kind: GraphNodeKind; count: number; }
export interface GraphEdge { source: string; target: string; relations: string[]; weight: number; }
export interface GraphData { nodes: GraphNode[]; edges: GraphEdge[]; }

export interface AnalyzeResponse { _id: string; _saved_to: string; }

export function errorMessage(err: unknown, fallback = 'Request failed'): string {
    const e = err as { error?: { error?: string }; message?: string };
    return e?.error?.error ?? e?.message ?? fallback;
}

@Injectable({ providedIn: 'root' })
export class AnalysisService {
    private http = inject(HttpClient);
    private base = '/api';

    private _summaries = signal<AnalysisSummary[]>([]);
    private _details = signal<Record<string, AnalysisDetail>>({});
    private _charts = signal<ChartsOverview | null>(null);
    private _graph = signal<GraphData | null>(null);
    private _loading = signal(false);
    private _error = signal<string | null>(null);
    private loaded = false;

    readonly summaries = this._summaries.asReadonly();
    readonly charts = this._charts.asReadonly();
    readonly graph = this._graph.asReadonly();
    readonly loading = this._loading.asReadonly();
    readonly error = this._error.asReadonly();

    // Derived, always in sync with the cached list. Counts of facts only.
    readonly stats = computed(() => {
        const list = this._summaries();
        return {
            total: list.length,
            domains: new Set(list.map((a) => a.sender_domain).filter(Boolean)).size,
            spfFailed: list.filter((a) => a.spf === 'fail' || a.spf === 'softfail').length,
            synthetic: list.filter((a) => a.synthetic).length,
        };
    });

    loadAll(force = false): void {
        if (this.loaded && !force) return;

        this._loading.set(true);
        this._error.set(null);

        this.http.get<AnalysisSummary[]>(`${this.base}/analyses`).subscribe({
            next: (list) => {
                this._summaries.set(list);
                this.loaded = true;
                this._loading.set(false);
            },
            error: (err) => {
                this._error.set(errorMessage(err, 'Failed to load analyses'));
                this._loading.set(false);
            },
        });
    }

    loadCharts(force = false): void {
        if (this._charts() && !force) return;
        this.http.get<ChartsOverview>(`${this.base}/charts`).subscribe({
            next: (charts) => this._charts.set(charts),
            error: (err) => this._error.set(errorMessage(err, 'Failed to load charts')),
        });
    }

    loadGraph(force = false): void {
        if (this._graph() && !force) return;
        this.http.get<GraphData>(`${this.base}/graph`).subscribe({
            next: (graph) => this._graph.set(graph),
            error: (err) => this._error.set(errorMessage(err, 'Failed to load graph')),
        });
    }

    refreshAll(): void {
        this._details.set({});
        this.loadAll(true);
        this.loadCharts(true);
        this.loadGraph(true);
    }

    // Heavy data: fetch once per ID, then serve from cache
    loadDetail(id: string): Observable<AnalysisDetail> {
        const cached = this._details()[id];
        if (cached) return of(cached);

        return this.http.get<AnalysisDetail>(`${this.base}/analyses/${encodeURIComponent(id)}`).pipe(
            tap((d) => this._details.update((m) => ({ ...m, [id]: d })))
        );
    }

    // Pasted text is sent as JSON, an uploaded file as multipart form data.
    analyze(input: string | File): Observable<AnalyzeResponse> {
        let body: { raw_email: string } | FormData;
        if (typeof input === 'string') {
            body = { raw_email: input };
        } else {
            body = new FormData();
            body.append('file', input);
        }
        return this.http
            .post<AnalyzeResponse>(`${this.base}/analyze`, body)
            .pipe(tap(() => this.refreshAll()));
    }
}
