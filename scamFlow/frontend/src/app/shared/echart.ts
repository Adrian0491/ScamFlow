import {
    Component, DestroyRef, ElementRef, afterNextRender, effect, inject, input, viewChild,
} from '@angular/core';
import type { EChartsCoreOption, EChartsType } from 'echarts/core';

let echartsReady: Promise<typeof import('echarts/core')> | null = null;

// Loaded on demand and tree-shaken, so the charting code stays out of the initial bundle.
function loadEcharts() {
    echartsReady ??= (async () => {
        const [core, charts, components, renderers] = await Promise.all([
            import('echarts/core'),
            import('echarts/charts'),
            import('echarts/components'),
            import('echarts/renderers'),
        ]);
        core.use([
            charts.BarChart, charts.PieChart,
            components.GridComponent, components.TooltipComponent, components.LegendComponent,
            renderers.CanvasRenderer,
        ]);
        return core;
    })();
    return echartsReady;
}

@Component({
    selector: 'app-echart',
    template: '<div #host class="chart" role="img" [attr.aria-label]="label()"></div>',
    styles: [':host { display: block; height: 100%; } .chart { width: 100%; height: 100%; }'],
})
export class EchartComponent {
    readonly option = input.required<EChartsCoreOption>();
    readonly label = input('Chart');

    private host = viewChild.required<ElementRef<HTMLDivElement>>('host');
    private chart: EChartsType | undefined;
    private resizeObserver: ResizeObserver | undefined;
    private destroyed = false;

    constructor() {
        afterNextRender(async () => {
            try {
                const echarts = await loadEcharts();
                if (this.destroyed) return;
                const element = this.host().nativeElement;
                this.chart = echarts.init(element);
                this.chart.setOption(this.option());
                this.resizeObserver = new ResizeObserver(() => this.chart?.resize());
                this.resizeObserver.observe(element);
            } catch (err) {
                console.error('Failed to render chart', err);
            }
        });

        effect(() => {
            const option = this.option();
            this.chart?.setOption(option, true);
        });

        inject(DestroyRef).onDestroy(() => {
            this.destroyed = true;
            this.resizeObserver?.disconnect();
            this.chart?.dispose();
        });
    }
}
