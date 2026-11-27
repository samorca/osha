import {
  Children,
  cloneElement,
  createContext,
  isValidElement,
  useContext,
  useId,
  useState,
} from "react";

import type {
  KeyboardEvent,
  ReactElement,
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Tabs
   ========================================================= */

export type TabsVariant =
  | "line"
  | "pills";

interface TabsContextValue {
  activeValue: string;

  setActiveValue: (
    value: string,
  ) => void;

  baseId: string;
}


const TabsContext =
  createContext<TabsContextValue | null>(
    null,
  );


function useTabsContext() {
  const context =
    useContext(TabsContext);

  if (!context) {
    throw new Error(
      "Tabs components must be used inside <Tabs>.",
    );
  }

  return context;
}


/* =========================================================
   Tabs Root
   ========================================================= */

export interface TabsProps {
  children: ReactNode;

  value?: string;

  defaultValue?: string;

  onValueChange?: (
    value: string,
  ) => void;

  className?: string;
}


export function Tabs({
  children,
  value,
  defaultValue = "",
  onValueChange,
  className,
}: TabsProps) {
  const [internalValue, setInternalValue] =
    useState(defaultValue);

  const baseId =
    useId();

  const controlled =
    value !== undefined;

  const activeValue =
    value ?? internalValue;


  function setActiveValue(
    nextValue: string,
  ) {
    if (!controlled) {
      setInternalValue(nextValue);
    }

    onValueChange?.(nextValue);
  }


  const classes = [
    "ui-tabs",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <TabsContext.Provider
      value={{
        activeValue,
        setActiveValue,
        baseId,
      }}
    >
      <div className={classes.join(" ")}>
        {children}
      </div>
    </TabsContext.Provider>
  );
}


/* =========================================================
   Tabs List
   ========================================================= */

export interface TabsListProps {
  children: ReactNode;

  variant?: TabsVariant;

  className?: string;

  ariaLabel?: string;
}


export function TabsList({
  children,
  variant = "line",
  className,
  ariaLabel = "Tabs",
}: TabsListProps) {
  const {
    activeValue,
    setActiveValue,
  } = useTabsContext();

  const classes = [
    "ui-tabs__list",
    `ui-tabs__list--${variant}`,
  ];

  if (className) {
    classes.push(className);
  }


  const validChildren =
    Children
      .toArray(children)
      .filter(isValidElement) as ReactElement<
        TabsTriggerProps
      >[];


  function handleKeyDown(
    event: KeyboardEvent<HTMLDivElement>,
  ) {
    if (
      event.key !== "ArrowRight" &&
      event.key !== "ArrowLeft" &&
      event.key !== "Home" &&
      event.key !== "End"
    ) {
      return;
    }

    event.preventDefault();

    const enabledTabs =
      validChildren.filter(
        (child) =>
          !child.props.disabled,
      );

    if (enabledTabs.length === 0) {
      return;
    }


    const currentIndex =
      enabledTabs.findIndex(
        (child) =>
          child.props.value === activeValue,
      );


    let nextIndex =
      currentIndex;


    if (event.key === "Home") {
      nextIndex = 0;
    }

    if (event.key === "End") {
      nextIndex =
        enabledTabs.length - 1;
    }

    if (event.key === "ArrowRight") {
      nextIndex =
        currentIndex < 0
          ? 0
          : (
              currentIndex + 1
            ) % enabledTabs.length;
    }

    if (event.key === "ArrowLeft") {
      nextIndex =
        currentIndex <= 0
          ? enabledTabs.length - 1
          : currentIndex - 1;
    }


    const nextTab =
      enabledTabs[nextIndex];

    if (!nextTab) {
      return;
    }


    setActiveValue(
      nextTab.props.value,
    );


    requestAnimationFrame(() => {
      const element =
        document.querySelector<HTMLElement>(
          `[data-tab-value="${CSS.escape(
            nextTab.props.value,
          )}"]`,
        );

      element?.focus();
    });
  }


  return (
    <div
      role="tablist"
      aria-label={ariaLabel}
      className={classes.join(" ")}
      onKeyDown={handleKeyDown}
    >
      {validChildren.map((child) =>
        cloneElement(child, {
          variant,
        }),
      )}
    </div>
  );
}


/* =========================================================
   Tab Trigger
   ========================================================= */

export interface TabsTriggerProps {
  value: string;

  children: ReactNode;

  icon?: ReactNode;

  badge?: ReactNode;

  disabled?: boolean;

  className?: string;

  variant?: TabsVariant;
}


export function TabsTrigger({
  value,
  children,
  icon,
  badge,
  disabled = false,
  className,
  variant = "line",
}: TabsTriggerProps) {
  const {
    activeValue,
    setActiveValue,
    baseId,
  } = useTabsContext();

  const active =
    activeValue === value;

  const tabId =
    `${baseId}-tab-${value}`;

  const panelId =
    `${baseId}-panel-${value}`;


  const classes = [
    "ui-tabs__trigger",
    `ui-tabs__trigger--${variant}`,
  ];

  if (active) {
    classes.push(
      "ui-tabs__trigger--active",
    );
  }

  if (className) {
    classes.push(className);
  }


  return (
    <button
      id={tabId}
      type="button"
      role="tab"
      className={classes.join(" ")}
      aria-selected={active}
      aria-controls={panelId}
      tabIndex={active ? 0 : -1}
      disabled={disabled}
      data-tab-value={value}
      onClick={() => {
        setActiveValue(value);
      }}
    >
      {icon && (
        <span
          className="ui-tabs__icon"
          aria-hidden="true"
        >
          {icon}
        </span>
      )}

      <span className="ui-tabs__label">
        {children}
      </span>

      {badge && (
        <span className="ui-tabs__badge">
          {badge}
        </span>
      )}
    </button>
  );
}


/* =========================================================
   Tab Content
   ========================================================= */

export interface TabsContentProps {
  value: string;

  children: ReactNode;

  className?: string;

  forceMount?: boolean;
}


export function TabsContent({
  value,
  children,
  className,
  forceMount = false,
}: TabsContentProps) {
  const {
    activeValue,
    baseId,
  } = useTabsContext();

  const active =
    activeValue === value;


  if (
    !active &&
    !forceMount
  ) {
    return null;
  }


  const panelId =
    `${baseId}-panel-${value}`;

  const tabId =
    `${baseId}-tab-${value}`;


  const classes = [
    "ui-tabs__content",
  ];

  if (!active) {
    classes.push(
      "ui-tabs__content--hidden",
    );
  }

  if (className) {
    classes.push(className);
  }


  return (
    <div
      id={panelId}
      role="tabpanel"
      aria-labelledby={tabId}
      className={classes.join(" ")}
      hidden={!active}
      tabIndex={0}
    >
      {children}
    </div>
  );
}


export default Tabs;
