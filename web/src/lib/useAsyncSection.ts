import { useCallback, useEffect, useRef, useState } from 'react';

export interface AsyncSection<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
  reload: () => void;
}

/**
 * Loads one section of a page on its own, so a slow request never delays the others. `load` must be
 * memoized; it runs again whenever it changes (null pauses loading). The previous data stays visible
 * while reloading, and an answer to a superseded request is dropped.
 */
export function useAsyncSection<T>(load: (() => Promise<T>) | null): AsyncSection<T> {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(load !== null);
  const [error, setError] = useState<string | null>(null);
  const latest = useRef(0);

  const reload = useCallback(() => {
    const request = ++latest.current;
    setError(null);
    setLoading(load !== null);
    if (!load) return;
    load()
      .then((res) => {
        if (request === latest.current) setData(res);
      })
      .catch((err: unknown) => {
        if (request === latest.current) setError(err instanceof Error ? err.message : 'Request failed');
      })
      .finally(() => {
        if (request === latest.current) setLoading(false);
      });
  }, [load]);

  useEffect(() => {
    reload();
    return () => {
      latest.current++;
    };
  }, [reload]);

  return { data, loading, error, reload };
}
