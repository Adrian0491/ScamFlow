import {
    Component, DestroyRef, ElementRef, afterNextRender, effect, inject, input, viewChild,
} from '@angular/core';
import type { Core, ElementDefinition } from 'cytoscape';
import { GraphData } from '../services/analysis.service';
import { CHART_TEXT, GRAPH_COLORS } from './chart-theme';

function toElements(data: GraphData): ElementDefinition[] {
    const nodes = data.nodes.map((n) => ({
        data: { id: n.id, label: n.label, kind: n.kind, count: n.count },
    }));
    const edges = data.edges.map((e) => ({
        data: {
            id: `${e.source}>${e.target}`,
            source: e.source,
            target: e.target,
            label: e.relations.join(', '),
            weight: e.weight,
        },
    }));
    return [...nodes, ...edges];
}

@Component({
    selector: 'app-relationship-graph',
    template: '<div #host class="graph" role="img" aria-label="Relationship graph of domains, IPs, ASNs and linked hosts"></div>',
    styles: [':host { display: block; height: 100%; } .graph { width: 100%; height: 100%; overflow: hidden; }'],
})
export class RelationshipGraphComponent {
    readonly data = input.required<GraphData>();

    private host = viewChild.required<ElementRef<HTMLDivElement>>('host');
    private cy: Core | undefined;
    private resizeObserver: ResizeObserver | undefined;
    private destroyed = false;

    constructor() {
        afterNextRender(async () => {
            try {
                const cytoscape = (await import('cytoscape')).default;
                if (this.destroyed) return;
                this.resizeObserver = new ResizeObserver(() => {
                    this.cy?.resize();
                    this.cy?.fit(undefined, 30);
                });
                this.resizeObserver.observe(this.host().nativeElement);
                this.cy = cytoscape({
                    container: this.host().nativeElement,
                    elements: toElements(this.data()),
                    minZoom: 0.3,
                    maxZoom: 3,
                    style: [
                        {
                            selector: 'node',
                            style: {
                                label: 'data(label)',
                                color: CHART_TEXT,
                                'font-size': 10,
                                'text-valign': 'bottom',
                                'text-margin-y': 4,
                                'text-outline-width': 2,
                                'text-outline-color': '#0f1115',
                                width: 'mapData(count, 1, 6, 24, 54)',
                                height: 'mapData(count, 1, 6, 24, 54)',
                                'background-color': '#6e7681',
                            },
                        },
                        ...Object.entries(GRAPH_COLORS).map(([kind, color]) => ({
                            selector: `node[kind = "${kind}"]`,
                            style: { 'background-color': color },
                        })),
                        {
                            selector: 'edge',
                            style: {
                                width: 'mapData(weight, 1, 4, 1, 4)',
                                'line-color': '#3b414d',
                                'target-arrow-color': '#3b414d',
                                'target-arrow-shape': 'triangle',
                                'curve-style': 'bezier',
                                label: 'data(label)',
                                'font-size': 8,
                                color: '#8b949e',
                                'text-rotation': 'autorotate',
                                'text-background-color': '#0f1115',
                                'text-background-opacity': 0.8,
                            },
                        },
                    ],
                    layout: { name: 'cose', animate: false, nodeDimensionsIncludeLabels: true },
                });
            } catch (err) {
                console.error('Failed to render graph', err);
            }
        });

        effect(() => {
            const data = this.data();
            const cy = this.cy;
            if (!cy) return;
            cy.elements().remove();
            cy.add(toElements(data));
            cy.layout({ name: 'cose', animate: false, nodeDimensionsIncludeLabels: true }).run();
        });

        inject(DestroyRef).onDestroy(() => {
            this.destroyed = true;
            this.resizeObserver?.disconnect();
            this.cy?.destroy();
        });
    }
}
