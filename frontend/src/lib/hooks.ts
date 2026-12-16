"use client";

import { useCallback, useEffect, useRef, useState } from "react";

import { isApiError } from "./api";

export interface ApiState<T> {
  data: T | null;
  error: string | null;
  loading: boolean;
  refreshing: boolean;
  updatedAt: Date | null;
  refresh: () => void;
}

export function errorMessage(error: unknown): string {
  if (isApiError(error)) {
    const requestSuffix = error.requestId ? ` (request ${error.requestId})` : "";
    return `${error.message}${requestSuffix}`;
  }
  if (error instanceof Error) return error.message;
  return "An unexpected error occurred.";
}

interface UseApiDataOptions {
  /** Poll interval in milliseconds. Omit to disable polling. */
  intervalMs?: number;
  /** Skip polling while the tab is hidden. Defaults to true. */
  pauseWhenHidden?: boolean;
}

/**
 * Fetch-on-mount + manual refresh + optional polling.
 *
 * The fetcher is read through a ref so callers do not have to memoise it; only
 * `deps` control when a fresh initial load runs.
 */
export function useApiData<T>(
  fetcher: (signal: AbortSignal) => Promise<T>,
  deps: ReadonlyArray<unknown>,
  options: UseApiDataOptions = {},
): ApiState<T> {
  const { intervalMs, pauseWhenHidden = true } = options;

  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [updatedAt, setUpdatedAt] = useState<Date | null>(null);

  const fetcherRef = useRef(fetcher);
  useEffect(() => {
    fetcherRef.current = fetcher;
  }, [fetcher]);

  const mountedRef = useRef(true);
  useEffect(() => {
    mountedRef.current = true;
    return () => {
      mountedRef.current = false;
    };
  }, []);

  const run = useCallback(
    async (signal: AbortSignal, mode: "initial" | "refresh") => {
      if (mode === "initial") setLoading(true);
      else setRefreshing(true);

      try {
        const result = await fetcherRef.current(signal);
        if (signal.aborted || !mountedRef.current) return;
        setData(result);
        setError(null);
        setUpdatedAt(new Date());
      } catch (caught) {
        if (signal.aborted || !mountedRef.current) return;
        if (caught instanceof DOMException && caught.name === "AbortError") return;
        setError(errorMessage(caught));
      } finally {
        if (!signal.aborted && mountedRef.current) {
          setLoading(false);
          setRefreshing(false);
        }
      }
    },
    [],
  );

  useEffect(() => {
    const controller = new AbortController();
    void run(controller.signal, "initial");
    return () => controller.abort();
  }, [run, ...deps]);

  const refresh = useCallback(() => {
    const controller = new AbortController();
    void run(controller.signal, "refresh");
  }, [run]);

  useEffect(() => {
    if (!intervalMs || intervalMs <= 0) return;
    const id = window.setInterval(() => {
      if (pauseWhenHidden && document.visibilityState === "hidden") return;
      const controller = new AbortController();
      void run(controller.signal, "refresh");
    }, intervalMs);
    return () => window.clearInterval(id);
  }, [intervalMs, pauseWhenHidden, run]);

  return { data, error, loading, refreshing, updatedAt, refresh };
}
