import { Fetcher, Lone, Runner, Store } from "./base";
import { CachedStore, ShellFetcher } from "./impl";

export function useRunner(r: Runner, c: string): string {
  return r.run(c);
}

export function useFetcher(f: Fetcher, u: string): string {
  return f.fetch(u);
}

export function useShell(s: ShellFetcher, u: string): string {
  return s.fetch(u);
}

export function useStore(s: Store, x: string): string {
  return s.save(x);
}

export function useLone(l: Lone): string {
  return l.go();
}

export function useCached(c: CachedStore, x: string): string {
  return c.save(x);
}
