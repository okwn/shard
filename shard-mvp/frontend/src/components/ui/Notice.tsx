type NoticeProps = {
  tone?: "default" | "success" | "danger" | "warning";
  title?: string;
  message: string;
};

export function Notice({ tone = "default", title, message }: NoticeProps) {
  return (
    <div className={`notice notice-${tone}`}>
      {title ? <strong>{title}</strong> : null}
      <span>{message}</span>
    </div>
  );
}
