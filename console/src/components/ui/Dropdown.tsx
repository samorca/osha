import {
  Check,
  ChevronRight,
} from "lucide-react";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useId,
  useRef,
  useState,
} from "react";

import type {
  ButtonHTMLAttributes,
  HTMLAttributes,
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Dropdown
   ========================================================= */

export type DropdownAlign =
  | "start"
  | "end";

interface DropdownContextValue {
  open: boolean;

  setOpen: (
    open: boolean,
  ) => void;

  toggle: () => void;

  menuId: string;
}


const DropdownContext =
  createContext<DropdownContextValue | null>(
    null,
  );


function useDropdownContext() {
  const context =
    useContext(DropdownContext);

  if (!context) {
    throw new Error(
      "Dropdown components must be used inside <Dropdown>.",
    );
  }

  return context;
}


/* =========================================================
   Root
   ========================================================= */

export interface DropdownProps {
  children: ReactNode;

  defaultOpen?: boolean;

  open?: boolean;

  onOpenChange?: (
    open: boolean,
  ) => void;

  className?: string;
}


export function Dropdown({
  children,
  defaultOpen = false,
  open: controlledOpen,
  onOpenChange,
  className,
}: DropdownProps) {
  const [internalOpen, setInternalOpen] =
    useState(defaultOpen);

  const containerRef =
    useRef<HTMLDivElement | null>(null);

  const menuId =
    useId();

  const isControlled =
    controlledOpen !== undefined;

  const open =
    controlledOpen ?? internalOpen;


  const setOpen = useCallback(
    (nextOpen: boolean) => {
      if (!isControlled) {
        setInternalOpen(nextOpen);
      }

      onOpenChange?.(nextOpen);
    },
    [
      isControlled,
      onOpenChange,
    ],
  );


  const toggle =
    useCallback(() => {
      setOpen(!open);
    }, [open, setOpen]);


  /* -------------------------------------------------------
     Outside Click / Escape
     ------------------------------------------------------- */

  useEffect(() => {
    if (!open) {
      return;
    }

    function handlePointerDown(
      event: PointerEvent,
    ) {
      const target =
        event.target as Node | null;

      if (
        target &&
        !containerRef.current?.contains(target)
      ) {
        setOpen(false);
      }
    }


    function handleKeyDown(
      event: KeyboardEvent,
    ) {
      if (event.key === "Escape") {
        setOpen(false);
      }
    }


    document.addEventListener(
      "pointerdown",
      handlePointerDown,
    );

    document.addEventListener(
      "keydown",
      handleKeyDown,
    );


    return () => {
      document.removeEventListener(
        "pointerdown",
        handlePointerDown,
      );

      document.removeEventListener(
        "keydown",
        handleKeyDown,
      );
    };
  }, [open, setOpen]);


  const classes = [
    "ui-dropdown",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <DropdownContext.Provider
      value={{
        open,
        setOpen,
        toggle,
        menuId,
      }}
    >
      <div
        ref={containerRef}
        className={classes.join(" ")}
      >
        {children}
      </div>
    </DropdownContext.Provider>
  );
}


/* =========================================================
   Trigger
   ========================================================= */

export interface DropdownTriggerProps
  extends ButtonHTMLAttributes<HTMLButtonElement> {
  children: ReactNode;
}


export function DropdownTrigger({
  children,
  className,
  onClick,
  type = "button",
  ...props
}: DropdownTriggerProps) {
  const {
    open,
    toggle,
    menuId,
  } = useDropdownContext();

  const classes = [
    "ui-dropdown__trigger",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <button
      type={type}
      className={classes.join(" ")}
      aria-haspopup="menu"
      aria-expanded={open}
      aria-controls={menuId}
      onClick={(event) => {
        onClick?.(event);

        if (!event.defaultPrevented) {
          toggle();
        }
      }}
      {...props}
    >
      {children}
    </button>
  );
}


/* =========================================================
   Menu
   ========================================================= */

export interface DropdownMenuProps
  extends HTMLAttributes<HTMLDivElement> {
  children: ReactNode;

  align?: DropdownAlign;

  width?: "auto" | "sm" | "md" | "lg";
}


export function DropdownMenu({
  children,
  align = "start",
  width = "auto",
  className,
  ...props
}: DropdownMenuProps) {
  const {
    open,
    menuId,
  } = useDropdownContext();

  if (!open) {
    return null;
  }


  const classes = [
    "ui-dropdown__menu",
    `ui-dropdown__menu--${align}`,
    `ui-dropdown__menu--${width}`,
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div
      id={menuId}
      role="menu"
      className={classes.join(" ")}
      {...props}
    >
      {children}
    </div>
  );
}


/* =========================================================
   Item
   ========================================================= */

export interface DropdownItemProps
  extends ButtonHTMLAttributes<HTMLButtonElement> {
  children: ReactNode;

  icon?: ReactNode;

  selected?: boolean;

  destructive?: boolean;

  keepOpen?: boolean;

  submenu?: boolean;
}


export function DropdownItem({
  children,
  icon,
  selected = false,
  destructive = false,
  keepOpen = false,
  submenu = false,
  className,
  onClick,
  disabled,
  type = "button",
  ...props
}: DropdownItemProps) {
  const {
    setOpen,
  } = useDropdownContext();

  const classes = [
    "ui-dropdown__item",
  ];

  if (selected) {
    classes.push(
      "ui-dropdown__item--selected",
    );
  }

  if (destructive) {
    classes.push(
      "ui-dropdown__item--destructive",
    );
  }

  if (className) {
    classes.push(className);
  }


  return (
    <button
      type={type}
      role="menuitem"
      className={classes.join(" ")}
      disabled={disabled}
      onClick={(event) => {
        onClick?.(event);

        if (
          !event.defaultPrevented &&
          !keepOpen
        ) {
          setOpen(false);
        }
      }}
      {...props}
    >
      {icon && (
        <span
          className="ui-dropdown__item-icon"
          aria-hidden="true"
        >
          {icon}
        </span>
      )}

      <span className="ui-dropdown__item-label">
        {children}
      </span>

      {selected && (
        <Check
          className="ui-dropdown__check"
          size={15}
          strokeWidth={2}
          aria-hidden="true"
        />
      )}

      {submenu && (
        <ChevronRight
          className="ui-dropdown__submenu-icon"
          size={15}
          strokeWidth={1.8}
          aria-hidden="true"
        />
      )}
    </button>
  );
}


/* =========================================================
   Label
   ========================================================= */

export interface DropdownLabelProps
  extends HTMLAttributes<HTMLDivElement> {
  children: ReactNode;
}


export function DropdownLabel({
  children,
  className,
  ...props
}: DropdownLabelProps) {
  const classes = [
    "ui-dropdown__label",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div
      className={classes.join(" ")}
      {...props}
    >
      {children}
    </div>
  );
}


/* =========================================================
   Separator
   ========================================================= */

export function DropdownSeparator() {
  return (
    <div
      className="ui-dropdown__separator"
      role="separator"
    />
  );
}


export default Dropdown;
