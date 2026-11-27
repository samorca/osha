import {
  LoaderCircle,
  Search as SearchIcon,
  X,
} from "lucide-react";

import {
  forwardRef,
  useId,
} from "react";

import type {
  ChangeEvent,
  InputHTMLAttributes,
  KeyboardEvent,
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Search
   ========================================================= */

export type SearchSize =
  | "sm"
  | "md"
  | "lg";


export interface SearchProps
  extends Omit<
    InputHTMLAttributes<HTMLInputElement>,
    "size" | "type" | "onChange"
  > {
  value?: string;

  defaultValue?: string;

  placeholder?: string;

  searchSize?: SearchSize;

  fullWidth?: boolean;

  loading?: boolean;

  clearable?: boolean;

  shortcut?: ReactNode;

  onChange?: (
    event: ChangeEvent<HTMLInputElement>,
  ) => void;

  onValueChange?: (
    value: string,
  ) => void;

  onSearch?: (
    value: string,
  ) => void;

  onClear?: () => void;
}


/* =========================================================
   Search Component
   ========================================================= */

export const Search = forwardRef<
  HTMLInputElement,
  SearchProps
>(function Search(
  {
    value,
    defaultValue,
    placeholder = "Search...",
    searchSize = "md",
    fullWidth = false,
    loading = false,
    clearable = true,
    shortcut,
    onChange,
    onValueChange,
    onSearch,
    onClear,
    className,
    id,
    disabled,
    onKeyDown,
    ...props
  },
  ref,
) {
  const generatedId =
    useId();

  const inputId =
    id ?? generatedId;


  /* -------------------------------------------------------
     Classes
     ------------------------------------------------------- */

  const containerClasses = [
    "ui-search",
  ];

  if (fullWidth) {
    containerClasses.push(
      "ui-search--full-width",
    );
  }


  const controlClasses = [
    "ui-search__control",
    `ui-search__control--${searchSize}`,
  ];

  if (disabled) {
    controlClasses.push(
      "ui-search__control--disabled",
    );
  }

  if (className) {
    controlClasses.push(className);
  }


  /* -------------------------------------------------------
     Change
     ------------------------------------------------------- */

  function handleChange(
    event: ChangeEvent<HTMLInputElement>,
  ) {
    onChange?.(event);

    onValueChange?.(
      event.target.value,
    );
  }


  /* -------------------------------------------------------
     Keyboard
     ------------------------------------------------------- */

  function handleKeyDown(
    event: KeyboardEvent<HTMLInputElement>,
  ) {
    onKeyDown?.(event);

    if (event.defaultPrevented) {
      return;
    }

    if (event.key === "Enter") {
      onSearch?.(
        event.currentTarget.value,
      );
    }

    if (
      event.key === "Escape" &&
      event.currentTarget.value &&
      clearable
    ) {
      event.preventDefault();

      onValueChange?.("");
      onClear?.();
    }
  }


  /* -------------------------------------------------------
     Clear
     ------------------------------------------------------- */

  function handleClear() {
    onValueChange?.("");

    onClear?.();
  }


  /* -------------------------------------------------------
     Controlled Value State
     ------------------------------------------------------- */

  const currentValue =
    typeof value === "string"
      ? value
      : undefined;

  const showClear =
    clearable &&
    !disabled &&
    !loading &&
    Boolean(currentValue);


  /* -------------------------------------------------------
     Render
     ------------------------------------------------------- */

  return (
    <div
      className={containerClasses.join(" ")}
      role="search"
    >
      <div
        className={controlClasses.join(" ")}
      >
        <SearchIcon
          className="ui-search__icon"
          size={17}
          strokeWidth={1.8}
          aria-hidden="true"
        />

        <input
          ref={ref}
          id={inputId}
          type="search"
          className="ui-search__input"
          value={value}
          defaultValue={defaultValue}
          placeholder={placeholder}
          disabled={disabled}
          onChange={handleChange}
          onKeyDown={handleKeyDown}
          {...props}
        />

        <div className="ui-search__actions">

          {loading && (
            <LoaderCircle
              className="ui-search__spinner"
              size={16}
              strokeWidth={1.8}
              aria-label="Searching"
            />
          )}

          {showClear && (
            <button
              type="button"
              className="ui-search__clear"
              aria-label="Clear search"
              onClick={handleClear}
            >
              <X
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />
            </button>
          )}

          {shortcut &&
            !loading &&
            !showClear && (
              <span
                className="ui-search__shortcut"
                aria-hidden="true"
              >
                {shortcut}
              </span>
            )}

        </div>
      </div>
    </div>
  );
});


Search.displayName = "Search";


export default Search;
