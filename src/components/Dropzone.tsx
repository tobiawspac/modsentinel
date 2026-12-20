import { useEffect, useRef, useState } from 'react';

interface Props {
  onFile: (file: File) => void;
  disabled?: boolean;
  compact?: boolean;
}

export default function Dropzone({ onFile, disabled = false, compact = false }: Props) {
  const [over, setOver] = useState(false);
  const inputRef = useRef<HTMLInputElement>(null);
  const depth = useRef(0);
  const onFileRef = useRef(onFile);
  onFileRef.current = onFile;
  const disabledRef = useRef(disabled);
  disabledRef.current = disabled;

  useEffect(() => {
    const hasFiles = (e: DragEvent) =>
      Array.from(e.dataTransfer?.types ?? []).includes('Files');

    const onEnter = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      depth.current += 1;
      setOver(true);
    };
    const onOver = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      if (e.dataTransfer) e.dataTransfer.dropEffect = disabledRef.current ? 'none' : 'copy';
    };
    const onLeave = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      depth.current = Math.max(0, depth.current - 1);
      if (depth.current === 0) setOver(false);
    };
    const onDrop = (e: DragEvent) => {
      if (!hasFiles(e)) return;
      e.preventDefault();
      depth.current = 0;
      setOver(false);
      if (disabledRef.current) return;
      const f = e.dataTransfer?.files?.[0];
      if (f) onFileRef.current(f);
    };

    window.addEventListener('dragenter', onEnter);
    window.addEventListener('dragover', onOver);
    window.addEventListener('dragleave', onLeave);
    window.addEventListener('drop', onDrop);
    return () => {
      window.removeEventListener('dragenter', onEnter);
      window.removeEventListener('dragover', onOver);
      window.removeEventListener('dragleave', onLeave);
      window.removeEventListener('drop', onDrop);
    };
  }, []);

  const openPicker = () => {
    if (disabled) return;
    inputRef.current?.click();
  };

  const handleChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    const f = e.target.files?.[0];
    e.target.value = '';
    if (f) onFile(f);
  };

  const zoneClass = [
    'dropzone',
    compact ? 'dropzone--compact' : '',
    over ? 'is-over' : '',
    disabled ? 'is-disabled' : '',
  ]
    .filter(Boolean)
    .join(' ');

  return (
    <div className={zoneClass}>
      <input
        ref={inputRef}
        className="sr-only"
        type="file"
        accept=".jar,.zip,application/java-archive,application/zip"
        onChange={handleChange}
        tabIndex={-1}
      />
      {compact ? (
        <div className="dz-compact-row">
          <span className="dz-compact-icon" aria-hidden="true">
            <ShieldPlus />
          </span>
          <div className="dz-compact-copy">
            <strong>Drop another JAR here</strong>
            <span>or pick one from disk – the file stays in your browser only</span>
          </div>
          <button type="button" className="btn btn-ghost" onClick={openPicker} disabled={disabled}>
            Choose file
          </button>
        </div>
      ) : (
        <button type="button" className="dz-big" onClick={openPicker} disabled={disabled}>
          <span className="dz-icon" aria-hidden="true">
            <ShieldPlus />
          </span>
          <span className="dz-title">{over ? 'Drop the file to analyze' : 'Drop a Minecraft JAR here'}</span>
          <span className="dz-sub">or click to choose a file · .jar / .zip · max 256 MB</span>
          <span className="dz-badge">
            <LockIcon /> Analysis runs locally – nothing is uploaded
          </span>
        </button>
      )}
      {over && (
        <div className="dz-overlay" aria-hidden="true">
          <span>{compact ? 'Drop to analyze' : 'Drop the file here'}</span>
        </div>
      )}
    </div>
  );
}

function ShieldPlus() {
  return (
    <svg viewBox="0 0 48 48" width="44" height="44" fill="none" stroke="currentColor" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round">
      <path d="M24 5 39 11v11.5c0 9-6 15.8-15 18.5-9-2.7-15-9.5-15-18.5V11L24 5Z" />
      <path d="M24 17v12M18 23h12" />
    </svg>
  );
}

function LockIcon() {
  return (
    <svg viewBox="0 0 16 16" width="12" height="12" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
      <rect x="3" y="7" width="10" height="7" rx="1.5" />
      <path d="M5.5 7V5a2.5 2.5 0 0 1 5 0v2" />
    </svg>
  );
}
