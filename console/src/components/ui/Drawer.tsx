import {
  X,
} from "lucide-react";

import {
  useEffect,
  useId,
  useRef,
} from "react";

import type {
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Generic Drawer
   ========================================================= */

export type DrawerSide =
  | "left"
  | "right";

export type DrawerSize =
  | "sm"
  | "md"
  | "lg"
  | "xl";

export interface DrawerProps {
  open: boolean;

  children: ReactNode;

  title?: ReactNode;

  description?: ReactNode;

  footer?: ReactNode;

  side?: DrawerSide;

  size?: DrawerSize;

  closeOnBackdrop?: boolean;

  closeOnEscape?: boolean;

  showCloseButton?: boolean;

  onClose: () => void;

  className?: string;
}


/* =========================================================
   Focusable Elements
   ========================================================= */

const FOCUSABLE_SELECTOR = [
  "a[href]",
  "button:not([disabled])",
  "textarea:not([disabled])",
  "input:not([disabled])",
  "select:not([disabled])",
  '[tabindex]:not([tabindex="-1"])',
].join(",");


function getFocusableElements(
  container: HTMLElement,
): HTMLElement[] {
  return Array.from(
    container.querySelectorAll<HTMLElement>(
      FOCUSABLE_SELECTOR,
    ),
  ).filter((element) => {
    if (
      element.getAttribute("aria-hidden") ===
      "true"
    ) {
      return false;
    }

    const style =
      window.getComputedStyle(element);

    if (
      style.display === "none" ||
      style.visibility === "hidden"
    ) {
      return false;
    }

    return true;
  });
}


/* =========================================================
   Drawer
   ========================================================= */

export function Drawer({
  open,
  children,
  title,
  description,
  footer,
  side = "right",
  size = "md",
  closeOnBackdrop = true,
  closeOnEscape = true,
  showCloseButton = true,
  onClose,
  className,
}: DrawerProps) {
  const titleId =
    useId();

  const descriptionId =
    useId();

  const panelRef =
    useRef<HTMLElement | null>(null);

  const closeButtonRef =
    useRef<HTMLButtonElement | null>(null);

  const previousFocusedElement =
    useRef<HTMLElement | null>(null);


  /* -------------------------------------------------------
     Escape
     ------------------------------------------------------- */

  useEffect(() => {
    if (
      !open ||
      !closeOnEscape
    ) {
      return;
    }

    function handleKeyDown(
      event: KeyboardEvent,
    ) {
      if (event.key === "Escape") {
        event.preventDefault();

        onClose();
      }
    }

    document.addEventListener(
      "keydown",
      handleKeyDown,
    );

    return () => {
      document.removeEventListener(
        "keydown",
        handleKeyDown,
      );
    };
  }, [
    open,
    closeOnEscape,
    onClose,
  ]);


  /* -------------------------------------------------------
     Body Scroll Lock
     ------------------------------------------------------- */

  useEffect(() => {
    if (!open) {
      return;
    }

    const previousOverflow =
      document.body.style.overflow;

    document.body.style.overflow =
      "hidden";

    return () => {
      document.body.style.overflow =
        previousOverflow;
    };
  }, [open]);


  /* -------------------------------------------------------
     Initial Focus / Focus Restore
     ------------------------------------------------------- */

  useEffect(() => {
    if (!open) {
      return;
    }

    previousFocusedElement.current =
      document.activeElement instanceof HTMLElement
        ? document.activeElement
        : null;


    requestAnimationFrame(() => {
      if (
        showCloseButton &&
        closeButtonRef.current
      ) {
        closeButtonRef.current.focus();

        return;
      }

      panelRef.current?.focus();
    });


    return () => {
      previousFocusedElement.current?.focus();
    };
  }, [
    open,
    showCloseButton,
  ]);


  /* -------------------------------------------------------
     Focus Trap
     ------------------------------------------------------- */

  useEffect(() => {
    if (!open) {
      return;
    }

    function handleFocusTrap(
      event: KeyboardEvent,
    ) {
      if (
        event.key !== "Tab" ||
        !panelRef.current
      ) {
        return;
      }

      const focusable =
        getFocusableElements(
          panelRef.current,
        );

      if (focusable.length === 0) {
        event.preventDefault();

        panelRef.current.focus();

        return;
      }

      const firstElement =
        focusable[0];

      const lastElement =
        focusable[
          focusable.length - 1
        ];

      if (
        event.shiftKey &&
        document.activeElement === firstElement
      ) {
        event.preventDefault();

        lastElement?.focus();

        return;
      }

      if (
        !event.shiftKey &&
        document.activeElement === lastElement
      ) {
        event.preventDefault();

        firstElement?.focus();
      }
    }

    document.addEventListener(
      "keydown",
      handleFocusTrap,
    );

    return () => {
      document.removeEventListener(
        "keydown",
        handleFocusTrap,
      );
    };
  }, [open]);


  /* -------------------------------------------------------
     Hidden
     ------------------------------------------------------- */

  if (!open) {
    return null;
  }


  /* -------------------------------------------------------
     Classes
     ------------------------------------------------------- */

  const panelClasses = [
    "ui-drawer__panel",
    `ui-drawer__panel--${side}`,
    `ui-drawer__panel--${size}`,
  ];

  if (className) {
    panelClasses.push(className);
  }


  /* -------------------------------------------------------
     Render
     ------------------------------------------------------- */

  return (
    <div className="ui-drawer">
      <button
        type="button"
        className="ui-drawer__backdrop"
        aria-label="Close drawer"
        tabIndex={-1}
        onClick={
          closeOnBackdrop
            ? onClose
            : undefined
        }
      />

      <section
        ref={panelRef}
        className={panelClasses.join(" ")}
        role="dialog"
        aria-modal="true"
        aria-labelledby={
          title
            ? titleId
            : undefined
        }
        aria-describedby={
          description
            ? descriptionId
            : undefined
        }
        tabIndex={-1}
      >

        {(title ||
          description ||
          showCloseButton) && (
          <header className="ui-drawer__header">
            <div className="ui-drawer__heading">
              {title && (
                <h2
       id={titleId}
                  className="ui-drawer__title"
                >
                  {title}
                </h2>
              )}

              {description && (
                <div
                  id={descriptionId}
                  className="ui-drawer__description"
                >
                  {description}
                </div>
              )}
            </div>

            {showCloseButton && (
              <button
                ref={closeButtonRef}
                type="button"
                className="ui-drawer__close"
                aria-label="Close drawer"
                onClick={onClose}
              >
                <X
                  size={19}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              </button>
            )}
          </header>
        )}

        <div className="ui-drawer__content">
          {children}
        </div>

        {footer && (
          <footer className="ui-drawer__footer">
            {footer}
          </footer>
        )}
      </section>
    </div>
  );
}


export default Drawer;
