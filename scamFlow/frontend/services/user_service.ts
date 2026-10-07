import { Injectable, inject, signal, computed } from '@angular/core';
import { HttpClient } from '@angular/common/http';
import { Observable, of, tap } from 'rxjs';

export type AuthResult = 'pass' | 'fail' | 'softfail' | 'none';
export type Verdict = 'scam' | 'suspicious' | 'clean';
export type ReportStatus = 'pending' | 'sent' | 'acknowledged';

export interface AuthChecks { spf: AuthResult; dkim: AuthResult; dmarc: AuthResult; }

export interface DomainIntel {
    domain: string;
    registrar: string | null;
    created: string | null;
    age_days: number | null;
    nameservers: string[];
    mx: string[];
    abuse_contact: string | null;
}

export interface AnalysisSummary {
    id: string;
    received_at: string;
    sender: string;
    subject: string;
    verdict: Verdict;
    score: number;
    report_status: ReportStatus;
}

export interface AnalysisDetail extends AnalysisSummary {
    auth: AuthChecks;
    domains: DomainIntel[];
    urls: string[];
}

@Injectable({ providedIn: 'root' })
export class AnalysisService {
    private http = inject(HttpClient);
    private base = '/api/analyses';

    private _summaries = signal<AnalysisSummary[]>([]);
    private _details = signal<Record<string, AnalysisDetail>>({});
    private _loading = signal(false);
    private _error = signal<string | null>(null);
    private loaded = false;

    readonly summaries = this._summaries.asReadonly();
    readonly loading = this._loading.asReadonly();
    readonly error = this._error.asReadonly();

    // Derived, always in sync with the cached list
    readonly stats = computed(() => {
        const list = this._summaries();
        return {
            total: list.length,
            scam: list.filter((a) => a.verdict === 'scam').length,
            suspicious: list.filter((a) => a.verdict === 'suspicious').length,
            pendingReports: list.filter((a) => a.report_status === 'pending').length,
        };
    });

    readonly topRisk = computed(() =>
        [...this._summaries()].sort((a, b) => b.score - a.score).slice(0, 5)
    );

    loadAll(force = false): void {
        if (this.loaded && !force) return;

        this._loading.set(true);
        this._error.set(null);

        this.http.get<AnalysisSummary[]>(this.base).subscribe({
            next: (list) => {
                this._summaries.set(list);
                this.loaded = true;
                this._loading.set(false);
            },
            error: (err) => {
                this._error.set(err.message ?? 'Failed to load analyses');
                this._loading.set(false);
            },
        });
    }

    // Heavy data: fetch once per ID, then serve from cache
    loadDetail(id: string): Observable<AnalysisDetail> {
        const cached = this._details()[id];
        if (cached) return of(cached);

        return this.http.get<AnalysisDetail>(`${this.base}/${id}`).pipe(
            tap((d) => this._details.update((m) => ({ ...m, [id]: d })))
        );
    }
}