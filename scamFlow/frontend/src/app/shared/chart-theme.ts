export const CHART_TEXT = '#c9d1d9';
export const CHART_MUTED = '#8b949e';
export const CHART_GRID = '#2a2f3a';
export const CHART_ACCENT = '#e63946';

export const AUTH_COLORS: Record<string, string> = {
    pass: '#3fb950',
    fail: '#e63946',
    softfail: '#f4a261',
    neutral: '#9aa0a6',
    none: '#6e7681',
    temperror: '#a371f7',
    permerror: '#a371f7',
    unknown: '#484f58',
};

export const axisStyle = {
    axisLine: { lineStyle: { color: CHART_GRID } },
    axisLabel: { color: CHART_MUTED },
    splitLine: { lineStyle: { color: CHART_GRID } },
};

export const GRAPH_COLORS: Record<string, string> = {
    domain: '#e63946',
    ip: '#4cc9f0',
    asn: '#f4a261',
    link: '#9aa0a6',
};
