import { useEffect, useMemo, useRef } from 'react';
import * as echarts from 'echarts';
import { translate, type Lang } from '../lib/i18n';
import type { Theme } from './Shell';
import { HelpTip } from './HelpTip';

export interface ChartSeries {
  name: string;
  color: string;
  data: Array<[number, number]>;
  area?: boolean;
  yAxisIndex?: number;
  dashed?: boolean;
  type?: 'line' | 'bar';
  stack?: string;
}

export interface ChartAxis {
  name?: string;
  min?: number;
  max?: number;
  unit?: string;
}

interface MetricsChartProps {
  lang: Lang;
  theme: Theme;
  title: string;
  subtitle?: string;
  helpTip?: string;
  series: ChartSeries[];
  yAxes?: ChartAxis[];
  height?: number;
  loading?: boolean;
  emptyText?: string;
}

export function readThemePalette(theme: Theme) {
  if (typeof window !== 'undefined') {
    const cs = getComputedStyle(document.documentElement);
    const textPrimary = cs.getPropertyValue('--text-primary').trim();
    const textSecondary = cs.getPropertyValue('--text-secondary').trim();
    const textMuted = cs.getPropertyValue('--text-muted').trim();
    const border = cs.getPropertyValue('--border').trim();
    const surface2 = cs.getPropertyValue('--bg-surface-2').trim();
    if (textPrimary && border) {
      return {
        textPrimary,
        textSecondary: textSecondary || textPrimary,
        textMuted: textMuted || textSecondary || textPrimary,
        border,
        tooltipBg: surface2 || (theme === 'dark' ? '#2a2a2c' : '#fafafc'),
      };
    }
  }
  return theme === 'dark'
    ? {
        textPrimary: '#ffffff',
        textSecondary: '#cccccc',
        textMuted: '#9a9aa0',
        border: 'rgba(255, 255, 255, 0.12)',
        tooltipBg: '#2a2a2c',
      }
    : {
        textPrimary: '#1d1d1f',
        textSecondary: '#333333',
        textMuted: '#7a7a7a',
        border: '#e0e0e0',
        tooltipBg: '#ffffff',
      };
}

export function MetricsChart({
  lang,
  theme,
  title,
  subtitle,
  helpTip,
  series,
  yAxes,
  height = 210,
  loading = false,
  emptyText,
}: MetricsChartProps) {
  const containerRef = useRef<HTMLDivElement>(null);
  const chartRef = useRef<echarts.ECharts | null>(null);

  const maxPoints = useMemo(
    () => series.reduce((acc, s) => Math.max(acc, s.data.length), 0),
    [series],
  );
  const hasData = maxPoints > 0;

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
    }

    const palette = readThemePalette(theme);
    const axesConfig: ChartAxis[] = yAxes && yAxes.length > 0 ? yAxes : [{ min: 0 }];

    const option: echarts.EChartsOption = {
      animation: false,
      grid: {
        left: 46,
        right: axesConfig.length > 1 ? 46 : 16,
        top: 28,
        bottom: 24,
      },
      tooltip: {
        trigger: 'axis',
        backgroundColor: palette.tooltipBg,
        borderColor: palette.border,
        borderWidth: 1,
        textStyle: {
          color: palette.textPrimary,
          fontSize: 12,
          fontFamily: "'Inter Variable', -apple-system, BlinkMacSystemFont, sans-serif",
        },
        axisPointer: {
          type: 'line',
          lineStyle: { color: palette.textMuted, width: 1, type: 'dashed' },
        },
      },
      legend: {
        top: 0,
        right: 4,
        itemWidth: 12,
        itemHeight: 6,
        textStyle: {
          color: palette.textSecondary,
          fontSize: 11,
        },
      },
      xAxis: {
        type: 'time',
        boundaryGap: ['2%', '2%'],
        axisLine: { lineStyle: { color: palette.border } },
        axisTick: { show: false },
        axisLabel: {
          color: palette.textMuted,
          fontSize: 11,
          fontFamily: "'Inter Variable', -apple-system, BlinkMacSystemFont, sans-serif",
        },
        splitLine: { show: false },
      },
      yAxis: axesConfig.map((ax, idx) => ({
        type: 'value',
        name: ax.name,
        min: ax.min,
        max: ax.max,
        position: idx === 0 ? 'left' : 'right',
        nameTextStyle: {
          color: palette.textMuted,
          fontSize: 10,
        },
        axisLabel: {
          color: palette.textMuted,
          fontSize: 11,
          fontFamily: "'Inter Variable', -apple-system, BlinkMacSystemFont, sans-serif",
          formatter: ax.unit ? `{value}${ax.unit}` : '{value}',
        },
        splitLine: {
          show: idx === 0,
          lineStyle: { color: palette.border, type: 'dashed' },
        },
      })),
      series: series.map((s) => ({
        name: s.name,
        type: s.type ?? 'line',
        stack: s.stack,
        yAxisIndex: s.yAxisIndex ?? 0,
        smooth: s.type !== 'bar' && maxPoints > 2,
        showSymbol: maxPoints <= 2,
        symbolSize: maxPoints <= 2 ? 6 : 4,
        data: s.data.map(([tsSec, val]) => [tsSec * 1000, Number(val.toFixed(2))]),
        itemStyle: { color: s.color },
        lineStyle: {
          color: s.color,
          width: 1.75,
          type: s.dashed ? 'dashed' : 'solid',
        },
        areaStyle: s.area
          ? {
              color: s.color,
              opacity: theme === 'dark' ? 0.14 : 0.12,
            }
          : undefined,
      })),
    };

    chart.setOption(option, { notMerge: true });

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
  }, [hasData, maxPoints, series, theme, yAxes]);

  useEffect(() => {
    return () => {
      if (chartRef.current) {
        chartRef.current.dispose();
        chartRef.current = null;
      }
    };
  }, []);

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

interface ChartCardProps {
  lang: Lang;
  title: string;
  subtitle?: string;
  helpTip?: string;
  height?: number;
  hasData: boolean;
  loading?: boolean;
  emptyText?: string;
  containerRef: React.RefObject<HTMLDivElement | null>;
}

export function ChartCard({
  lang,
  title,
  subtitle,
  helpTip,
  height = 210,
  hasData,
  loading = false,
  emptyText,
  containerRef,
}: ChartCardProps) {
  return (
    <div
      className="overflow-hidden rounded-[18px] border"
      style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--border)' }}
    >
      <div
        className="flex items-center justify-between gap-2 border-b px-5 py-3.5"
        style={{ backgroundColor: 'var(--bg-surface)', borderColor: 'var(--divider-soft)' }}
      >
        <div className="flex items-center gap-1.5 min-w-0">
          <span className="truncate text-[15px] font-semibold tracking-[-0.015em]">{title}</span>
          {helpTip && <HelpTip lang={lang} text={helpTip} />}
        </div>
        {subtitle && (
          <span className="truncate text-[12px] tabular-nums" style={{ color: 'var(--text-muted)' }}>
            {subtitle}
          </span>
        )}
      </div>

      <div className="relative p-4" style={{ height }}>
        {!hasData ? (
          <div
            className="flex h-full items-center justify-center text-[13px]"
            style={{ color: 'var(--text-muted)' }}
          >
            {loading ? translate(lang, 'common.loading') : emptyText ?? translate(lang, 'common.noData')}
          </div>
        ) : (
          <div ref={containerRef} className="h-full w-full" />
        )}
      </div>
    </div>
  );
}
