// Renders sigils off the main thread. Messages: {id, name, bins, size, iters} → {id, rgba, size}.
import { renderSigil, type Bins } from "./flame";

interface Job {
  id: number;
  name: string;
  bins: Bins;
  size: number;
  iters: number;
}

self.onmessage = (e: MessageEvent<Job>) => {
  const { id, name, bins, size, iters } = e.data;
  try {
    const rgba = renderSigil(name, bins, size, iters);
    (self as unknown as Worker).postMessage({ id, size, rgba }, [rgba.buffer]);
  } catch (err) {
    (self as unknown as Worker).postMessage({ id, size, error: String(err) });
  }
};
