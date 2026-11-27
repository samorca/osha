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
   Detail Drawer
   ========================================================= */

export type DetailDrawerSize =
  | "sm"
  | "md"
  | "lg"
  | "xl";

export interface DetailDrawerProps {
  open: boolean;

  title: string;

  description?: string;

  eyebrow?: string;

  status?: ReactNode;

  children: ReactNode;

  footer?: ReactNode;

  size?: DetailDrawerSize;

  closeOnBackdrop?: boolean;

  onClose: () => void;
}


/* =========================================================
   DetailDrawer
   ========================================================= */

export function DetailDrawer({
  open,
  title,
  description,
  eyebrow,
  status,
  children,
  footer,
  size = "md",
  closeOnBackdrop = true,
  onClose,
}: DetailDrawerProps) {
  const titleId = useId();
  const descriptionId = useId();

  const drawerRef =
    useRef<HTMLElement | null>(null);

  const closeButtonRef =
    useRef<HTMLButtonElement | null>(null);


  /* -------------------------------------------------------
     Keyboard Handling
     ------------------------------------------------------- */

  useEffect(() => {
    if (!open) {
      return;
    }

    const handleKeyDown = (
      event: KeyboardEvent,
    ) => {
      if (event.key === "Escape") {
        onClose();
      }
    };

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
  }, [open, onClose]);


  /* -------------------------------------------------------
     Body Scroll Lock
     ------------------------------------------------------- */

  useEffect(() => {
    if (!open) {
      return;
    }

    const previousOverflow =
      document.body.style.overflow;

    document.body.style.overflow = "hidden";

    return () => {
      document.body.style.overflow =
        previousOverflow;
    };
  }, [open]);


  /* -------------------------------------------------------
     Initial Focus
     ------------------------------------------------------- */

  useEffect(() => {
    if (!open) {
      return;
    }

    closeButtonRef.current?.focus();
  }, [open]);


  /* -------------------------------------------------------
     Hidden State
     ------------------------------------------------------- */

  if (!open) {
    return null;
  }


  /* -------------------------------------------------------
     Render
     ------------------------------------------------------- */

  return (
    <div
      className="detail-drawer"
      role="presentation"
    >
      <button
        type="button"
        className="detail-drawer__backdrop"
        aria-label="Close detail panel"
        tabIndex={-1}
        onClick={
          closeOnBackdrop
            ? onClose
            : undefined
        }
      />

      <section
        ref={drawerRef}
        className={[
          "detail-drawer__panel",
          `detail-drawer__panel--${size}`,
        ].join(" ")}
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        aria-describedby={
          description
            ? descriptionId
            : undefined
        }
      >

        {/* -------------------------------------------------
            Header
            ------------------------------------------------- */}

        <header className="detail-drawer__header">

          <div className="detail-drawer__heading">

            {eyebrow && (
              <span className="detail-drawer__eyebrow">
                {eyebrow}
              </span>
            )}

            <div className="detail-drawer__title-row">

              <h2
                id={titleId}
                className="detail-drawer__title"
              >
                {title}
              </h2>

              {status && (
                <div className="detail-drawer__status">
                  {status}
                </div>
              )}

            </div>

            {description && (
              <p
                id={descriptionId}
                className="detail-drawer__description"
              >
                {description}
              </p>
            )}

          </div>

          <button
            ref={closeButtonRef}
            type="button"
            className="detail-drawer__close"
            aria-label="Close detail panel"
            onClick={onClose}
          >
            <X
              size={19}
              strokeWidth={1.8}
              aria-hidden="true"
            />
          </button>

        </header>


        {/* -------------------------------------------------
            Content
            ------------------------------------------------- */}

        <div className="detail-drawer__content">
          {children}
        </div>


        {/* -------------------------------------------------
            Footer
            ------------------------------------------------- */}

        {footer && (
          <footer className="detail-drawer__footer">
            {footer}
          </footer>
        )}

      </section>
    </div>
  );
}


export default DetailDrawer;
