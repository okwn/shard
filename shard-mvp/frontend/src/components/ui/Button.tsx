import type { ButtonHTMLAttributes, PropsWithChildren } from "react";

type ButtonProps = PropsWithChildren<
  ButtonHTMLAttributes<HTMLButtonElement> & {
    variant?: "primary" | "secondary" | "danger" | "ghost";
    size?: "sm" | "md";
    block?: boolean;
  }
>;

export function Button({
  children,
  className = "",
  variant = "secondary",
  size = "md",
  block = false,
  ...props
}: ButtonProps) {
  return (
    <button
      className={`button button-${variant} button-${size} ${block ? "button-block" : ""} ${className}`.trim()}
      {...props}
    >
      {children}
    </button>
  );
}
