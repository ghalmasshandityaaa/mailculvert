import { useState } from 'react'
import { Check, Copy } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogHeader, DialogTitle } from '@/components/ui/dialog'

export function CopyValue({ label, value }: { label: string; value: string }) {
  const [copied, setCopied] = useState(false)
  async function copy() {
    // The clipboard is unavailable on plain HTTP outside localhost; the text stays selectable.
    await navigator.clipboard?.writeText(value).then(() => {
      setCopied(true)
      setTimeout(() => setCopied(false), 2000)
    }, () => undefined)
  }
  return (
    <div className="flex items-center gap-2">
      <span className="w-24 shrink-0 text-xs text-muted-foreground">{label}</span>
      <code className="min-w-0 flex-1 rounded border bg-muted px-2 py-1 text-xs break-all select-all">{value}</code>
      <Button variant="ghost" size="icon-sm" onClick={copy} aria-label={`Copy ${label.toLowerCase()}`}>
        {copied ? <Check aria-hidden /> : <Copy aria-hidden />}
      </Button>
      <span role="status" className="sr-only">{copied ? 'Copied' : ''}</span>
    </div>
  )
}

/** A secret that the server does not give out again. */
export function ShownOnce({ title, text, label, value, onClose }: { title: string; text: string; label: string; value: string | undefined; onClose: () => void }) {
  return (
    <Dialog open={value !== undefined} onOpenChange={(open) => !open && onClose()}>
      <DialogContent>
        <DialogHeader><DialogTitle>{title}</DialogTitle><DialogDescription>{text}</DialogDescription></DialogHeader>
        {value && <CopyValue label={label} value={value} />}
        <Button onClick={onClose}>Done</Button>
      </DialogContent>
    </Dialog>
  )
}
