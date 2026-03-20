import { maskSecret } from "../../lib/format";

type MaskedSecretValueProps = {
  revealedValue?: string | null;
};

export function MaskedSecretValue({ revealedValue }: MaskedSecretValueProps) {
  return <code className="secret-value">{revealedValue ? revealedValue : maskSecret()}</code>;
}
