import { ChevronLeft, ChevronRight } from 'lucide-react';
import { Button } from './Button';

export interface PaginationProps {
  page: number; // 1-based
  pageSize: number;
  total: number;
  onPageChange: (page: number) => void;
  label?: string;
}

export function pageCount(total: number, pageSize: number): number {
  return Math.max(1, Math.ceil(Math.max(0, total) / Math.max(1, pageSize)));
}

export function Pagination({ page, pageSize, total, onPageChange, label = 'Pagination' }: PaginationProps) {
  const pages = pageCount(total, pageSize);
  const current = Math.min(Math.max(1, page), pages);
  const from = total === 0 ? 0 : (current - 1) * pageSize + 1;
  const to = Math.min(total, current * pageSize);
  return (
    <nav aria-label={label} className="flex flex-wrap items-center justify-between gap-2 text-xs text-ink-3">
      <p>
        Rows {from}–{to} of {total}
      </p>
      <div className="flex items-center gap-1">
        <Button size="sm" variant="ghost" aria-label="Previous page" disabled={current <= 1} onClick={() => onPageChange(current - 1)} icon={<ChevronLeft aria-hidden="true" size={14} />} />
        <span aria-current="page" className="px-2 text-ink-2">
          Page {current} of {pages}
        </span>
        <Button size="sm" variant="ghost" aria-label="Next page" disabled={current >= pages} onClick={() => onPageChange(current + 1)} icon={<ChevronRight aria-hidden="true" size={14} />} />
      </div>
    </nav>
  );
}
