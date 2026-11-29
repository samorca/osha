import {
  createContext,
  useContext,
  useState,
} from "react";

import type {
  PropsWithChildren,
} from "react";


interface ConsolePreviewContextValue {
  previewAccessGranted: boolean;
  enterPreview: () => void;
}


const ConsolePreviewContext =
  createContext<ConsolePreviewContextValue | null>(null);


export function ConsolePreviewProvider({
  children,
}: PropsWithChildren) {
  const [
    previewAccessGranted,
    setPreviewAccessGranted,
  ] = useState(false);

  function enterPreview() {
    setPreviewAccessGranted(true);
  }

  return (
    <ConsolePreviewContext.Provider
      value={{
        previewAccessGranted,
        enterPreview,
      }}
    >
      {children}
    </ConsolePreviewContext.Provider>
  );
}


export function useConsolePreview() {
  const context = useContext(ConsolePreviewContext);

  if (!context) {
    throw new Error(
      "useConsolePreview must be used within ConsolePreviewProvider.",
    );
  }

  return context;
}
