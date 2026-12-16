import type { ReactNode } from "react";

import { Card, EmptyState, PageHeader } from "@/components/ui";

export function ModulePlaceholder({
  title,
  phase,
  summary,
  children,
}: {
  title: string;
  phase: string;
  summary: string;
  children?: ReactNode;
}) {
  return (
    <>
      <PageHeader title={title} description={summary} />
      <Card title="Module not yet available">
        <EmptyState title={`${title} arrives in ${phase}`}>
          {children ?? (
            <>
              This section is intentionally empty. No data is shown because the
              backend module that will supply it has not been implemented yet.
            </>
          )}
        </EmptyState>
      </Card>
    </>
  );
}
