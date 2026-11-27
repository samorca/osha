import {
  LoaderCircle,
} from "lucide-react";

import {
  forwardRef,
} from "react";

import type {
  ButtonHTMLAttributes,
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Button
   ========================================================= */

export type ButtonVariant =
  | "primary"
  | "secondary"
  | "ghost"
  | "danger"
  | "success";

export type ButtonSize =
  | "sm"
  | "md"
  | "lg";

export interface ButtonProps
  extends ButtonHTMLAttributes<HTMLButtonElement> {
  variant?: ButtonVariant;

  size?: ButtonSize;

  loading?: boolean;

  fullWidth?: boolean;

  leftIcon?: ReactNode;

  rightIcon?: ReactNode;
}


/* =========================================================
   Button Component
   ========================================================= */

export const Button = forwardRef<
  HTMLButtonElement,
  ButtonProps
>(function Button(
  {
    children,
    variant = "secondary",
    size = "md",
    loading = false,
    fullWidth = false,
    leftIcon,
    rightIcon,
    disabled,
    className,
    type = "button",
    ...props
  },
  ref,
) {
  const classes = [
    "ui-button",
    `ui-button--${variant}`,
    `ui-button--${size}`,
  ];

  if (fullWidth) {
    classes.push("ui-button--full-width");
  }

  if (loading) {
    classes.push("ui-button--loading");
  }

  if (className) {
    classes.push(className);
  }

  const isDisabled =
    disabled || loading;

  return (
    <button
      ref={ref}
      type={type}
      className={classes.join(" ")}
      disabled={isDisabled}
      aria-busy={loading || undefined}
      {...props}
    >
      {loading ? (
        <LoaderCircle
          className="ui-button__spinner"
          size={16}
          strokeWidth={1.8}
          aria-hidden="true"
        />
      ) : (
        leftIcon && (
          <span
            className="ui-button__icon"
            aria-hidden="true"
          >
            {leftIcon}
          </span>
        )
      )}

      <span className="ui-button__label">
        {children}
      </span>

      {!loading && rightIcon && (
        <span
          className="ui-button__icon"
          aria-hidden="true"
        >
          {rightIcon}
        </span>
      )}
    </button>
  );
});


Button.displayName = "Button";


export default Button;
