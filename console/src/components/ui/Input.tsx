import {
  forwardRef,
  useId,
} from "react";

import type {
  InputHTMLAttributes,
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Input
   ========================================================= */

export type InputSize =
  | "sm"
  | "md"
  | "lg";

export interface InputProps
  extends Omit<
    InputHTMLAttributes<HTMLInputElement>,
    "size"
  > {
  label?: ReactNode;

  description?: ReactNode;

  error?: ReactNode;

  inputSize?: InputSize;

  fullWidth?: boolean;

  leftIcon?: ReactNode;

  rightElement?: ReactNode;
}


/* =========================================================
   Input Component
   ========================================================= */

export const Input = forwardRef<
  HTMLInputElement,
  InputProps
>(function Input(
  {
    label,
    description,
    error,
    inputSize = "md",
    fullWidth = false,
    leftIcon,
    rightElement,
    className,
    id,
    disabled,
    ...props
  },
  ref,
) {
  const generatedId =
    useId();

  const inputId =
    id ?? generatedId;

  const descriptionId =
    `${inputId}-description`;

  const errorId =
    `${inputId}-error`;


  const describedBy = [
    description
      ? descriptionId
      : null,

    error
      ? errorId
      : null,
  ]
    .filter(Boolean)
    .join(" ") || undefined;


  const containerClasses = [
    "ui-input",
  ];

  if (fullWidth) {
    containerClasses.push(
      "ui-input--full-width",
    );
  }


  const wrapperClasses = [
    "ui-input__wrapper",
    `ui-input__wrapper--${inputSize}`,
  ];

  if (error) {
    wrapperClasses.push(
      "ui-input__wrapper--error",
    );
  }

  if (disabled) {
    wrapperClasses.push(
      "ui-input__wrapper--disabled",
    );
  }


  const inputClasses = [
    "ui-input__control",
  ];

  if (leftIcon) {
    inputClasses.push(
      "ui-input__control--with-left-icon",
    );
  }

  if (rightElement) {
    inputClasses.push(
      "ui-input__control--with-right-element",
    );
  }

  if (className) {
    inputClasses.push(className);
  }


  return (
    <div
      className={containerClasses.join(" ")}
    >
      {label && (
        <label
          htmlFor={inputId}
          className="ui-input__label"
        >
          {label}
        </label>
      )}

      <div
        className={wrapperClasses.join(" ")}
      >
        {leftIcon && (
          <span
            className="ui-input__left-icon"
            aria-hidden="true"
          >
            {leftIcon}
          </span>
        )}

        <input
          ref={ref}
          id={inputId}
          className={inputClasses.join(" ")}
          disabled={disabled}
          aria-invalid={
            error
              ? true
              : undefined
          }
          aria-describedby={describedBy}
          {...props}
        />

        {rightElement && (
          <span className="ui-input__right-element">
            {rightElement}
          </span>
        )}
      </div>

      {description && (
        <div
          id={descriptionId}
          className="ui-input__description"
        >
          {description}
        </div>
      )}

      {error && (
        <div
          id={errorId}
          className="ui-input__error"
          role="alert"
        >
          {error}
        </div>
      )}
    </div>
  );
});


Input.displayName = "Input";


export default Input;
