import { useEffect, useRef } from 'react';
import * as echarts from 'echarts';
import type { Lang } from '../lib/i18n';
import type { Theme } from './Shell';
import { ChartCard, readThemePalette } from './MetricsChart';

function useEChart(
  containerRef: React.RefObject<HTMLDivElement | null>,
  hasData: boolean,
  buildOption: () => echarts.EChartsOption,
  onChartClick?: (params: echarts.ECElementEvent) => void,
) {
  const chartRef = useRef<echarts.ECharts | null>(null);
  const clickRef = useRef(onChartClick);
  clickRef.current = onChartClick;

  useEffect(() => {
    const el = containerRef.current;
    if (!el || !hasData) {
      if (chartRef.current) {
        chartRef.current.dispose();
        chartRef.current = null;
      }
      return;
    }

    let chart = chartRef.current;
    if (!chart || chart.isDisposed()) {
      chart = echarts.init(el);
      chartRef.current = chart;
      chart.on('click', (params) => {
        clickRef.current?.(params);
      });
    }

    chart.setOption(buildOption(), { notMerge: true });

    const observer =
      typeof ResizeObserver !== 'undefined'
        ? new ResizeObserver(() => {
            if (chartRef.current && !chartRef.current.isDisposed()) {
              chartRef.current.resize();
            }
          })
        : null;
    if (observer) {
      observer.observe(el);
    }

    return () => {
      observer?.disconnect();
    };
  }, [hasData, buildOption, containerRef]);

  useEffect(() => {
    return () => {
      if (chartRef.current) {
        chartRef.current.dispose();
        chartRef.current = null;
      }
    };
  }, []);
}

export interface DonutSlice {
  name: string;
  value: number;
  color: string;
}

interface DonutChartProps {
  lang: Lang;
  theme: Theme;
  title: string;
  subtitle?: string;
  helpTip?: string;
  slices: DonutSlice[];
  centerLabel?: string;
  height?: number;
  loading?: boolean;
  emptyText?: string;
  onSliceClick?: (name: string) => void;
}

export function DonutChart({
  lang,
  theme,
  title,
  subtitle,
  helpTip,
  slices,
  centerLabel,
  height = 240,
  loading = false,
  emptyText,
  onSliceClick,
}: DonutChartProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const nonZero = slices.filter((s) => s.value > 0);
  const total = nonZero.reduce((sum, s) => sum + s.value, 0);
  const hasData = total > 0;

  useEChart(
    containerRef,
    hasData,
    () => {
      const palette = readThemePalette(theme);
      return {
        animation: false,
        tooltip: {
          trigger: 'item',
          backgroundColor: palette.tooltipBg,
          borderColor: palette.border,
          borderWidth: 1,
          textStyle: {
            color: palette.textPrimary,
            fontSize: 12,
            fontFamily: "'Inter Variable', -apple-system, BlinkMacSystemFont, sans-serif",
          },
          formatter: (raw: unknown) => {
            const p = raw as { name?: string; value?: number; percent?: number };
            const val = Number(p.value ?? 0).toLocaleString();
            const pct = Number(p.percent ?? 0).toFixed(1);
            return `${p.name ?? ''}: <b>${val}</b> (${pct}%)`;
          },
        },
        legend: {
          orient: 'vertical',
          right: 8,
          top: 'middle',
          itemWidth: 10,
          itemHeight: 10,
          textStyle: {
            color: palette.textSecondary,
            fontSize: 11,
          },
        },
        series: [
          {
            name: title,
            type: 'pie',
            radius: ['52%', '76%'],
            center: ['33%', '50%'],
            avoidLabelOverlap: true,
            label: centerLabel
              ? {
                  show: true,
                  position: 'center',
                  formatter: `${total.toLocaleString()}\n${centerLabel}`,
                  color: palette.textPrimary,
                  fontSize: 12,
                  fontWeight: 600,
                  lineHeight: 16,
                }
              : { show: false },
            emphasis: {
              scale: true,
              scaleSize: 4,
            },
            data: nonZero.map((s) => ({
              name: s.name,
              value: s.value,
              itemStyle: { color: s.color },
            })),
          },
        ],
      };
    },
    onSliceClick
      ? (params) => {
          if (typeof params.name === 'string' && params.name) {
            onSliceClick(params.name);
          }
        }
      : undefined,
  );

  return (
    <ChartCard
      lang={lang}
      title={title}
      subtitle={subtitle}
      helpTip={helpTip}
      height={height}
      hasData={hasData}
      loading={loading}
      emptyText={emptyText}
      containerRef={containerRef}
    />
  );
}

export interface BarSeries {
  name: string;
  color: string;
  data: number[];
  stack?: string;
}

interface HorizontalBarChartProps {
  lang: Lang;
  theme: Theme;
  title: string;
  subtitle?: string;
  helpTip?: string;
  categories: string[];
  series: BarSeries[];
  height?: number;
  loading?: boolean;
  emptyText?: string;
  onBarClick?: (category: string) => void;
}

function truncateLabel(raw: string, maxLen = 28): string {
  if (raw.length <= maxLen) return raw;
  return `${raw.slice(0, maxLen - 1)}…`;
}

export function HorizontalBarChart({
  lang,
  theme,
  title,
  subtitle,
  helpTip,
  categories,
  series,
  height = 280,
  loading = false,
  emptyText,
  onBarClick,
}: HorizontalBarChartProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const hasData = categories.length > 0 && series.some((s) => s.data.some((v) => v > 0));

  useEChart(
    containerRef,
    hasData,
    () => {
      const palette = readThemePalette(theme);
      // Reverse categories & series data so the top rank displays at the top of Y-axis.
      const revCategories = [...categories].reverse();
      return {
        animation: false,
        grid: {
          left: 140,
          right: 18,
          top: series.length > 1 ? 30 : 12,
          bottom: 24,
        },
        tooltip: {
          trigger: 'axis',
          axisPointer: { type: 'shadow' },
          backgroundColor: palette.tooltipBg,
          borderColor: palette.border,
          borderWidth: 1,
          textStyle: {
            color: palette.textPrimary,
            fontSize: 12,
            fontFamily: "'Inter Variable', -apple-system, BlinkMacSystemFont, sans-serif",
          },
        },
        legend:
          series.length > 1
            ? {
                top: 0,
                right: 4,
                itemWidth: 12,
                itemHeight: 8,
                textStyle: { color: palette.textSecondary, fontSize: 11 },
              }
            : undefined,
        xAxis: {
          type: 'value',
          min: 0,
          axisLabel: { color: palette.textMuted, fontSize: 11 },
          splitLine: { lineStyle: { color: palette.border, type: 'dashed' } },
        },
        yAxis: {
          type: 'category',
          data: revCategories,
          axisLine: { lineStyle: { color: palette.border } },
          axisTick: { show: false },
          axisLabel: {
            color: palette.textSecondary,
            fontSize: 11,
            formatter: (val: string) => truncateLabel(val, 22),
          },
        },
        series: series.map((s) => ({
          name: s.name,
          type: 'bar',
          stack: s.stack,
          barMaxWidth: 18,
          itemStyle: { color: s.color, borderRadius: s.stack ? 0 : [0, 4, 4, 0] },
          data: [...s.data].reverse(),
        })),
      };
    },
    onBarClick
      ? (params) => {
          if (typeof params.name === 'string' && params.name) {
            onBarClick(params.name);
          }
        }
      : undefined,
  );

  return (
    <ChartCard
      lang={lang}
      title={title}
      subtitle={subtitle}
      helpTip={helpTip}
      height={height}
      hasData={hasData}
      loading={loading}
      emptyText={emptyText}
      containerRef={containerRef}
    />
  );
}

export interface GroupedBarSeries {
  name: string;
  color: string;
  data: number[];
  yAxisIndex?: number;
}

interface GroupedBarChartProps {
  lang: Lang;
  theme: Theme;
  title: string;
  subtitle?: string;
  helpTip?: string;
  categories: string[];
  series: GroupedBarSeries[];
  yAxes?: Array<{ name?: string; min?: number; max?: number; unit?: string }>;
  height?: number;
  loading?: boolean;
  emptyText?: string;
  onBarClick?: (category: string) => void;
}

export function GroupedBarChart({
  lang,
  theme,
  title,
  subtitle,
  helpTip,
  categories,
  series,
  yAxes,
  height = 220,
  loading = false,
  emptyText,
  onBarClick,
}: GroupedBarChartProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const hasData = categories.length > 0 && series.some((s) => s.data.length > 0);

  useEChart(
    containerRef,
    hasData,
    () => {
      const palette = readThemePalette(theme);
      const axesConfig = yAxes && yAxes.length > 0 ? yAxes : [{ min: 0 }];
      return {
        animation: false,
        grid: {
          left: 44,
          right: axesConfig.length > 1 ? 44 : 16,
          top: 32,
          bottom: 26,
        },
        tooltip: {
          trigger: 'axis',
          axisPointer: { type: 'shadow' },
          backgroundColor: palette.tooltipBg,
          borderColor: palette.border,
          borderWidth: 1,
          textStyle: {
            color: palette.textPrimary,
            fontSize: 12,
            fontFamily: "'Inter Variable', -apple-system, BlinkMacSystemFont, sans-serif",
          },
        },
        legend: {
          top: 0,
          right: 4,
          itemWidth: 12,
          itemHeight: 8,
          textStyle: { color: palette.textSecondary, fontSize: 11 },
        },
        xAxis: {
          type: 'category',
          data: categories,
          axisLine: { lineStyle: { color: palette.border } },
          axisTick: { show: false },
          axisLabel: { color: palette.textSecondary, fontSize: 11 },
        },
        yAxis: axesConfig.map((ax, idx) => ({
          type: 'value',
          name: ax.name,
          min: ax.min,
          max: ax.max,
          position: idx === 0 ? 'left' : 'right',
          axisLabel: {
            color: palette.textMuted,
            fontSize: 11,
            formatter: ax.unit ? `{value}${ax.unit}` : '{value}',
          },
          splitLine: {
            show: idx === 0,
            lineStyle: { color: palette.border, type: 'dashed' },
          },
        })),
        series: series.map((s) => ({
          name: s.name,
          type: 'bar',
          yAxisIndex: s.yAxisIndex ?? 0,
          barMaxWidth: 20,
          itemStyle: { color: s.color, borderRadius: [4, 4, 0, 0] },
          data: s.data.map((v) => Number(v.toFixed(2))),
        })),
      };
    },
    onBarClick
      ? (params) => {
          if (typeof params.name === 'string' && params.name) {
            onBarClick(params.name);
          }
        }
      : undefined,
  );

  return (
    <ChartCard
      lang={lang}
      title={title}
      subtitle={subtitle}
      helpTip={helpTip}
      height={height}
      hasData={hasData}
      loading={loading}
      emptyText={emptyText}
      containerRef={containerRef}
    />
  );
}

interface HeatmapChartProps {
  lang: Lang;
  theme: Theme;
  title: string;
  subtitle?: string;
  helpTip?: string;
  dayLabels: string[];
  /** Matrix cells as [hourIndex (0..23), dayIndex (0..6), value] */
  cells: Array<[number, number, number]>;
  height?: number;
  loading?: boolean;
  emptyText?: string;
}

const HOURS_24 = Array.from({ length: 24 }, (_, h) => String(h).padStart(2, '0'));

export function HeatmapChart({
  lang,
  theme,
  title,
  subtitle,
  helpTip,
  dayLabels,
  cells,
  height = 250,
  loading = false,
  emptyText,
}: HeatmapChartProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const maxVal = cells.reduce((acc, c) => Math.max(acc, c[2]), 0);
  const hasData = maxVal > 0;

  useEChart(containerRef, hasData, () => {
    const palette = readThemePalette(theme);
    return {
      animation: false,
      grid: {
        left: 48,
        right: 16,
        top: 12,
        bottom: 28,
      },
      tooltip: {
        position: 'top',
        backgroundColor: palette.tooltipBg,
        borderColor: palette.border,
        borderWidth: 1,
        textStyle: {
          color: palette.textPrimary,
          fontSize: 12,
          fontFamily: "'Inter Variable', -apple-system, BlinkMacSystemFont, sans-serif",
        },
        formatter: (raw: unknown) => {
          const p = raw as { value?: [number, number, number] };
          const [hr, dy, val] = p.value ?? [0, 0, 0];
          const hh = String(hr).padStart(2, '0');
          return `${dayLabels[dy] ?? ''} ${hh}:00–${hh}:59<br/><b>${val.toLocaleString()}</b>`;
        },
      },
      xAxis: {
        type: 'category',
        data: HOURS_24,
        splitArea: { show: true },
        axisLine: { lineStyle: { color: palette.border } },
        axisLabel: { color: palette.textMuted, fontSize: 11 },
      },
      yAxis: {
        type: 'category',
        data: dayLabels,
        splitArea: { show: true },
        axisLine: { lineStyle: { color: palette.border } },
        axisLabel: { color: palette.textSecondary, fontSize: 11 },
      },
      visualMap: {
        min: 0,
        max: maxVal,
        show: false,
        inRange: {
          color:
            theme === 'dark'
              ? ['#1f2937', '#1d4ed8', '#0284c7', '#22d3ee']
              : ['#eff6ff', '#93c5fd', '#3b82f6', '#1d4ed8'],
        },
      },
      series: [
        {
          name: title,
          type: 'heatmap',
          data: cells,
          emphasis: {
            itemStyle: {
              shadowBlur: 6,
              shadowColor: 'rgba(0, 0, 0, 0.25)',
            },
          },
        },
      ],
    };
  });

  return (
    <ChartCard
      lang={lang}
      title={title}
      subtitle={subtitle}
      helpTip={helpTip}
      height={height}
      hasData={hasData}
      loading={loading}
      emptyText={emptyText}
      containerRef={containerRef}
    />
  );
}
