import { Component, computed, input } from '@angular/core';
import { SectionData } from '../services/analysis.service';

export interface Row {
    label: string;
    text?: string;
    list?: string[];
}

function stringify(value: unknown): string {
    if (value === null || value === undefined || value === '') return '—';
    return typeof value === 'object' ? JSON.stringify(value) : String(value);
}

// Nested objects become "Parent · Child" rows; arrays become bullet lists.
export function flatten(data: unknown, prefix = ''): Row[] {
    if (Array.isArray(data)) {
        return data.length === 0
            ? [{ label: prefix, text: '—' }]
            : [{ label: prefix, list: data.map(stringify) }];
    }
    if (data !== null && typeof data === 'object') {
        return Object.entries(data).flatMap(([key, value]) =>
            flatten(value, prefix ? `${prefix} · ${key}` : key)
        );
    }
    return [{ label: prefix, text: stringify(data) }];
}

@Component({
    selector: 'app-report-section',
    templateUrl: './report-section.ng.html',
})
export class ReportSectionComponent {
    readonly sectionId = input.required<string>();
    readonly title = input.required<string>();
    readonly data = input<SectionData | undefined>(undefined);

    readonly rows = computed(() => flatten(this.data() ?? {}));

    // A section that failed entirely holds just {"Error": "..."}.
    readonly errorText = computed(() => {
        const data = this.data();
        if (!data) return null;
        const keys = Object.keys(data);
        return keys.length === 1 && keys[0] === 'Error' ? String(data['Error']) : null;
    });
}
