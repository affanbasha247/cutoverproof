import { useCallback, useState } from "react";

import { ApiError, apiPost } from "../services/api";

export interface UseApiActionResult<T> {
  data: T | null;
  loading: boolean;
  error: string | null;
  run: (body: unknown) => Promise<void>;
  reset: () => void;
}

export function useApiAction<T>(path: string): UseApiActionResult<T> {
  const [data, setData] = useState<T | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const run = useCallback(
    async (body: unknown) => {
      setLoading(true);
      setError(null);
      try {
        const result = await apiPost<T>(path, body);
        setData(result);
      } catch (cause: unknown) {
        setData(null);
        setError(
          cause instanceof ApiError
            ? cause.message
            : "Unexpected error while running the analysis.",
        );
      } finally {
        setLoading(false);
      }
    },
    [path],
  );

  const reset = useCallback(() => {
    setData(null);
    setError(null);
  }, []);

  return { data, loading, error, run, reset };
}
