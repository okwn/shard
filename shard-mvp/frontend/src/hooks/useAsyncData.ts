import { DependencyList, useEffect, useEffectEvent, useState } from "react";

type AsyncState<T> = {
  data: T | null;
  error: string | null;
  loading: boolean;
};

export function useAsyncData<T>(loader: () => Promise<T>, deps: DependencyList, enabled = true) {
  const [state, setState] = useState<AsyncState<T>>({
    data: null,
    error: null,
    loading: enabled
  });

  const run = useEffectEvent(async () => {
    if (!enabled) {
      setState((current) => ({ ...current, loading: false }));
      return;
    }

    setState((current) => ({
      data: current.data,
      error: null,
      loading: true
    }));

    try {
      const data = await loader();
      setState({
        data,
        error: null,
        loading: false
      });
    } catch (error) {
      setState({
        data: null,
        error: error instanceof Error ? error.message : "Request failed",
        loading: false
      });
    }
  });

  useEffect(() => {
    void run();
  }, deps);

  return {
    ...state,
    reload: run
  };
}
