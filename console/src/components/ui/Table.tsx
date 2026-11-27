import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
} from "lucide-react";

import type {
  HTMLAttributes,
  ReactNode,
  TableHTMLAttributes,
  TdHTMLAttributes,
  ThHTMLAttributes,
} from "react";


/* =========================================================
   OSHA Console
   Table
   ========================================================= */

export type TableDensity =
  | "compact"
  | "default"
  | "comfortable";

export interface TableProps
  extends TableHTMLAttributes<HTMLTableElement> {
  children: ReactNode;

  density?: TableDensity;

  striped?: boolean;

  hoverable?: boolean;

  stickyHeader?: boolean;
}


/* =========================================================
   Table Root
   ========================================================= */

export function Table({
  children,
  density = "default",
  striped = false,
  hoverable = true,
  stickyHeader = false,
  className,
  ...props
}: TableProps) {
  const classes = [
    "ui-table",
    `ui-table--${density}`,
  ];

  if (striped) {
    classes.push(
      "ui-table--striped",
    );
  }

  if (hoverable) {
    classes.push(
      "ui-table--hoverable",
    );
  }

  if (stickyHeader) {
    classes.push(
      "ui-table--sticky-header",
    );
  }

  if (className) {
    classes.push(className);
  }

  return (
    <div className="ui-table__container">
      <table
        className={classes.join(" ")}
        {...props}
      >
        {children}
      </table>
    </div>
  );
}


/* =========================================================
   Head
   ========================================================= */

export function TableHead({
  children,
  className,
  ...props
}: HTMLAttributes<HTMLTableSectionElement>) {
  const classes = [
    "ui-table__head",
  ];

  if (className) {
    classes.push(className);
  }

  return (
    <thead
      className={classes.join(" ")}
      {...props}
    >
      {children}
    </thead>
  );
}


/* =========================================================
   Body
   ========================================================= */

export function TableBody({
  children,
  className,
  ...props
}: HTMLAttributes<HTMLTableSectionElement>) {
  const classes = [
    "ui-table__body",
  ];

  if (className) {
    classes.push(className);
  }

  return (
    <tbody
      className={classes.join(" ")}
      {...props}
    >
      {children}
    </tbody>
  );
}


/* =========================================================
   Footer
   ========================================================= */

export function TableFooter({
  children,
  className,
  ...props
}: HTMLAttributes<HTMLTableSectionElement>) {
  const classes = [
    "ui-table__footer",
  ];

  if (className) {
    classes.push(className);
  }

  return (
    <tfoot
      className={classes.join(" ")}
      {...props}
    >
      {children}
    </tfoot>
  );
}


/* =========================================================
   Row
   ========================================================= */

export interface TableRowProps
  extends HTMLAttributes<HTMLTableRowElement> {
  selected?: boolean;

  clickable?: boolean;
}


export function TableRow({
  children,
  selected = false,
  clickable = false,
  className,
  ...props
}: TableRowProps) {
  const classes = [
    "ui-table__row",
  ];

  if (selected) {
    classes.push(
      "ui-table__row--selected",
    );
  }

  if (clickable) {
    classes.push(
      "ui-table__row--clickable",
    );
  }

  if (className) {
    classes.push(className);
  }

  return (
    <tr
      className={classes.join(" ")}
      aria-selected={
        selected || undefined
      }
      {...props}
    >
      {children}
    </tr>
  );
}


/* =========================================================
   Header Cell
   ========================================================= */

export type TableSortDirection =
  | "asc"
  | "desc"
  | null;

export interface TableHeaderCellProps
  extends ThHTMLAttributes<HTMLTableCellElement> {
  sortable?: boolean;

  sortDirection?: TableSortDirection;

  onSort?: () => void;

  align?: "left" | "center" | "right";
}


export function TableHeaderCell({
  children,
  sortable = false,
  sortDirection = null,
  onSort,
  align = "left",
  className,
  ...props
}: TableHeaderCellProps) {
  const classes = [
    "ui-table__header-cell",
    `ui-table__cell--${align}`,
  ];

  if (sortable) {
    classes.push(
      "ui-table__header-cell--sortable",
    );
  }

  if (className) {
    classes.push(className);
  }


  const ariaSort =
    sortDirection === "asc"
      ? "ascending"
      : sortDirection === "desc"
        ? "descending"
        : undefined;


  function renderSortIcon() {
    if (sortDirection === "asc") {
      return (
        <ArrowUp
          size={13}
          strokeWidth={1.8}
          aria-hidden="true"
        />
      );
    }

    if (sortDirection === "desc") {
      return (
        <ArrowDown
          size={13}
          strokeWidth={1.8}
          aria-hidden="true"
        />
      );
    }

    return (
      <ArrowUpDown
        size={13}
        strokeWidth={1.8}
        aria-hidden="true"
      />
    );
  }


  return (
    <th
      className={classes.join(" ")}
      aria-sort={ariaSort}
      {...props}
    >
      {sortable ? (
        <button
          type="button"
          className="ui-table__sort"
          onClick={onSort}
          disabled={!onSort}
        >
          <span>
            {children}
          </span>

          <span className="ui-table__sort-icon">
            {renderSortIcon()}
          </span>
        </button>
      ) : (
        children
      )}
    </th>
  );
}


/* =========================================================
   Cell
   ========================================================= */

export interface TableCellProps
  extends TdHTMLAttributes<HTMLTableCellElement> {
  align?: "left" | "center" | "right";

  mono?: boolean;

  muted?: boolean;
}


export function TableCell({
  children,
  align = "left",
  mono = false,
  muted = false,
  className,
  ...props
}: TableCellProps) {
  const classes = [
    "ui-table__cell",
    `ui-table__cell--${align}`,
  ];

  if (mono) {
    classes.push(
      "ui-table__cell--mono",
    );
  }

  if (muted) {
    classes.push(
      "ui-table__cell--muted",
    );
  }

  if (className) {
    classes.push(className);
  }

  return (
    <td
      className={classes.join(" ")}
      {...props}
    >
      {children}
    </td>
  );
}


/* =========================================================
   Caption
   ========================================================= */

export interface TableCaptionProps
  extends HTMLAttributes<HTMLTableCaptionElement> {
  children: ReactNode;
}


export function TableCaption({
  children,
  className,
  ...props
}: TableCaptionProps) {
  const classes = [
    "ui-table__caption",
  ];

  if (className) {
    classes.push(className);
  }

  return (
    <caption
      className={classes.join(" ")}
      {...props}
    >
      {children}
    </caption>
  );
}


/* =========================================================
   Empty Row
   ========================================================= */

export interface TableEmptyProps {
  colSpan: number;

  title?: ReactNode;

  description?: ReactNode;
}


export function TableEmpty({
  colSpan,
  title = "No data",
  description,
}: TableEmptyProps) {
  return (
    <TableRow>
      <TableCell
        colSpan={colSpan}
        className="ui-table__empty-cell"
      >
        <div className="ui-table__empty">
          <div className="ui-table__empty-title">
            {title}
          </div>

          {description && (
            <div className="ui-table__empty-description">
              {description}
            </div>
          )}
        </div>
      </TableCell>
    </TableRow>
  );
}


export default Table;
