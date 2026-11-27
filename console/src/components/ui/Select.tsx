import {
  ChevronDown,
} from "lucide-react";

import {
  forwardRef,
  useId,
} from "react";

import type {
  ReactNode,
  SelectHTMLAttributes,
} from "react";


/* =========================================================
   OSHA Console
   Select
   ========================================================= */

export type SelectSize =
  | "sm"
  | "md"
  | "lg";

export interface SelectOption {
  value: string;

  label: string;

  disabled?: boolean;
}

export interface SelectProps
  extends Omit<
    SelectHTMLAttributes<HTMLSelectElement>,
    "size"
  > {
  label?: ReactNode;

  description?: ReactNode;

  error?: ReactNode;

  options?: SelectOption[];

  placeholder?: string;

  selectSize?: SelectSize;

  fullWidth?: boolean;
}


/* =========================================================
   Select
   ========================================================= */

export const Select = forwardRef<
  HTMLSelectElement,
  SelectProps
>(function Select(
  {
    label,
    description,
    error,
    options,
    placeholder,
    selectSize = "md",
    fullWidth = false,
    className,
    id,
    disabled,
    children,
    ...props
  },
  ref,
) {
  const generatedId = useId();

  const selectId =
    id ?? generatedId;

  const descriptionId =
    `${selectId}-description`;

  const errorId =
    `${selectId}-error`;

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
    "ui-select",
  ];

  if (fullWidth) {
    containerClasses.push(
      "ui-select--full-width",
    );
  }


  const controlClasses = [
    "ui-select__control",
    `ui-select__control--${selectSize}`,
  ];

  if (error) {
    controlClasses.push(
      "ui-select__control--error",
    );
  }

  if (className) {
    controlClasses.push(className);
  }


  return (
    <div
      className={containerClasses.join(" ")}
    >
      {label && (
        <label
          className="ui-select__label"
          htmlFor={selectId}
        >
          {label}
        </label>
      )}

      <div className="ui-select__wrapper">
        <select
          ref={ref}
          id={selectId}
          className={controlClasses.join(" ")}
          disabled={disabled}
          aria-invalid={
            error
              ? true
              : undefined
          }
          aria-describedby={describedBy}
          {...props}
        >
          {placeholder && (
            <option
              value=""
              disabled
            >
              {placeholder}
            </option>
          )}

          {options?.map((option) => (
            <option
              key={option.value}
              value={option.value}
              disabled={option.disabled}
            >
              {option.label}
            </option>
          ))}

          {children}
        </select>

        <ChevronDown
          className="ui-select__chevron"
          size={16}
          strokeWidth={1.8}
          aria-hidden="true"
        />
      </div>

      {description && (
        <div
          id={descriptionId}
          className="ui-select__description"
        >
          {description}
        </div>
      )}

      {error && (
        <div
          id={errorId}
          className="ui-select__error"
          role="alert"
        >
          {error}
        </div>
      )}
    </div>
  );
});


Select.displayName = "Select";


export default Select;
