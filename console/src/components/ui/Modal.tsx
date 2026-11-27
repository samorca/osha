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
   Modal
   ========================================================= */

export type ModalSize =
  | "sm"
  | "md"
  | "lg"
  | "xl"
  | "full";

export interface ModalProps {
  open: boolean;

  title: ReactNode;

  description?: ReactNode;

  children: ReactNode;

  footer?: ReactNode;

  size?: ModalSize;

  closeOnBackdrop?: boolean;

  closeOnEscape?: boolean;

  showCloseButton?: boolean;

  onClose: () => void;

  className?: string;
}


/* =========================================================
   Modal Component
   ========================================================= */

export function Modal({
  open,
  title,
  description,
  children,
  footer,
  size = "md",
  closeOnBackdrop = true,
  closeOnEscape = true,
  showCloseButton = true,
  onClose,
  className,
}: ModalProps) {
  const titleId =
    useId();

  const descriptionId =
    useId();

  const modalRef =
    useRef<HTMLDivElement | null>(null);

  const closeButtonRef =
    useRef<HTMLButtonElement | null>(null);

  const previousFocusedElement =
    useRef<HTMLElement | null>(null);


  /* -------------------------------------------------------
     Escape Handling
     ------------------------------------------------------- */

  useEffect(() => {
    if (!open || !closeOnEscape) {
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
     Scroll Lock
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
     Initial / Restore Focus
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

      modalRef.current?.focus();
    });


    return () => {
      previousFocusedElement.current?.focus();
    };
  }, [
    open,
    showCloseButton,
  ]);


  /* -------------------------------------------------------
     Focus Containment
     ------------------------------------------------------- */

  useEffect(() => {
    if (!open) {
      return;
    }

    function handleTabKey(
      event: KeyboardEvent,
    ) {
      if (
        event.key !== "Tab" ||
        !modalRef.current
      ) {
        return;
      }


      const focusableElements =
        modalRef.current.querySelectorAll<HTMLElement>(
          [
            "a[href]",
            "button:not([disabled])",
            "textarea:not([disabled])",
            "input:not([disabled])",
            "select:not([disabled])",
            '[tabindex]:not([tabindex="-1"])',
          ].join(","),
        );


      if (focusableElements.length === 0) {
        event.preventDefault();

        modalRef.current.focus();

        return;
      }


      const firstElement =
        focusableElements[0];

      const lastElement =
        focusableElements[
          focusableElements.length - 1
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
      handleTabKey,
    );


    return () => {
      document.removeEventListener(
        "keydown",
        handleTabKey,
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

  const classes = [
    "ui-modal__panel",
    `ui-modal__panel--${size}`,
  ];

  if (className) {
    classes.push(className);
  }


  /* -------------------------------------------------------
     Render
     ------------------------------------------------------- */

  return (
    <div className="ui-modal">
      <button
        type="button"
        className="ui-modal__backdrop"
        aria-label="Close modal"
        tabIndex={-1}
        onClick={
          closeOnBackdrop
            ? onClose
            : undefined
        }
      />

      <div
        ref={modalRef}
        className={classes.join(" ")}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={
          description
            ? descriptionId
            : undefined
        }
        tabIndex={-1}
      >

        {/* -------------------------------------------------
            Header
            ------------------------------------------------- */}

        <header className="ui-modal__header">
          <div className="ui-modal__heading">
            <h2
              id={titleId}
              className="ui-modal__title"
            >
              {title}
            </h2>

            {description && (
              <div
                id={descriptionId}
                className="ui-modal__description"
              >
                {description}
              </div>
            )}
          </div>

          {showCloseButton && (
            <button
              ref={closeButtonRef}
              type="button"
              className="ui-modal__close"
              aria-label="Close modal"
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


        {/* -------------------------------------------------
            Content
            ------------------------------------------------- */}

        <div className="ui-modal__content">
          {children}
        </div>


        {/* -------------------------------------------------
            Footer
            ------------------------------------------------- */}

        {footer && (
          <footer className="ui-modal__footer">
            {footer}
          </footer>
        )}

      </div>
    </div>
  );
}


export default Modal;
