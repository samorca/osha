import {
  QueryClient,
  QueryClientProvider,
} from "@tanstack/react-query";

import type {
  PropsWithChildren,
} from "react";

import {
  ConsolePreviewProvider,
} from "@/context/ConsolePreviewContext";


/* =========================================================
   OSHA Console
   Global Application Providers
   ========================================================= */


/*
 * A single QueryClient instance is shared by the entire
 * console. This prevents a new cache from being created
 * whenever a component renders.
 */
const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      gcTime: 5 * 60_000,

      retry: 2,

      refetchOnWindowFocus: true,
      refetchOnReconnect: true,
    },

    mutations: {
      retry: 0,
    },
  },
});


/*
 * AppProviders is the global provider boundary for OSHA.
 *
 * Additional application-wide providers can be composed
 * here as they are implemented:
 *
 * - authentication
 * - environment selection
 * - theme state
 * - permissions
 * - notifications
 * - WebSocket connection state
 */
export function AppProviders({
  children,
}: PropsWithChildren) {
  return (
    <QueryClientProvider client={queryClient}>
      <ConsolePreviewProvider>
        {children}
      </ConsolePreviewProvider>
    </QueryClientProvider>
  );
}


export { queryClient };
