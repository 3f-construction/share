interface FooterProps {
  onNavigate: (path: string) => void;
}

export function Footer({ onNavigate }: FooterProps) {
  return (
    <footer className="mt-auto border-t border-white/10 bg-[var(--color-ink)] text-white/80">
      <div className="mx-auto flex max-w-6xl flex-col justify-between gap-6 px-4 py-10 sm:flex-row sm:items-center sm:px-6 lg:px-8">
        <div className="space-y-2">
          <img
            src="/logo-white.webp"
            alt="3F Construction"
            width={400}
            height={93}
            loading="lazy"
            decoding="async"
            className="h-10 w-auto opacity-95 sm:h-11"
          />
          <p className="text-xs text-white/65">
            202 N. Justine Street, Chicago, IL 60607 &bull; (312) 296-4855
          </p>
          <p className="text-[11px] text-white/50">
            Zero-Knowledge E2EE File Transfer for 3F Construction &amp; Monroe Residential. Hosted
            100% on Cloudflare.
          </p>
        </div>

        <nav
          aria-label="Footer"
          className="flex flex-wrap items-center gap-x-5 gap-y-2 text-xs font-medium text-white/75"
        >
          <a
            href="https://3fconstruction.net/"
            target="_blank"
            rel="noopener noreferrer"
            className="transition hover:text-white"
          >
            3F Construction
          </a>
          <a
            href="/privacy"
            onClick={(e) => {
              if (e.metaKey || e.ctrlKey || e.shiftKey || e.altKey || e.button !== 0) return;
              e.preventDefault();
              onNavigate('/privacy');
            }}
            className="transition hover:text-white"
          >
            Security &amp; Privacy
          </a>
          <a href="/llms.txt" className="transition hover:text-white">
            llms.txt
          </a>
        </nav>
      </div>
    </footer>
  );
}
