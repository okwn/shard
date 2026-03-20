import type { PropsWithChildren, ReactNode } from "react";

export function Table({ children }: PropsWithChildren) {
  return <table className="table">{children}</table>;
}

export function TableEmpty({ children, colSpan }: { children: ReactNode; colSpan: number }) {
  return (
    <tr>
      <td className="table-empty" colSpan={colSpan}>
        {children}
      </td>
    </tr>
  );
}
