import React, { useCallback, useEffect, useRef, useState } from 'react';
import JSZip from 'jszip';
import {
  Archive,
  ExternalLink,
  FolderOpen,
  FolderUp,
  Loader2,
  RefreshCw,
  Trash2,
  Upload,
} from 'lucide-react';

interface SiteStatus {
  ready: boolean;
  entryFile: string | null;
  fileCount: number;
  files: string[];
  folderName: string;
}

interface CollectedFile {
  relativePath: string;
  file: File;
}

async function readEntryRecursively(
  entry: FileSystemEntry,
  parentPath = ''
): Promise<CollectedFile[]> {
  if (entry.isFile) {
    const fileEntry = entry as FileSystemFileEntry;
    const file = await new Promise<File>((resolve, reject) => {
      fileEntry.file(resolve, reject);
    });
    const rel = parentPath ? `${parentPath}/${file.name}` : file.name;
    return [{ relativePath: rel, file }];
  }

  if (entry.isDirectory) {
    const dirEntry = entry as FileSystemDirectoryEntry;
    const reader = dirEntry.createReader();
    const allEntries: FileSystemEntry[] = [];

    const readBatch = (): Promise<FileSystemEntry[]> =>
      new Promise((resolve, reject) => {
        reader.readEntries(resolve, reject);
      });

    let batch = await readBatch();
    while (batch.length > 0) {
      allEntries.push(...batch);
      batch = await readBatch();
    }

    const nextParent = parentPath ? `${parentPath}/${entry.name}` : entry.name;
    const nested = await Promise.all(
      allEntries.map((child) => readEntryRecursively(child, nextParent))
    );
    return nested.flat();
  }

  return [];
}

export function FolderUploader() {
  const [status, setStatus] = useState<SiteStatus | null>(null);
  const [loadingStatus, setLoadingStatus] = useState(true);
  const [uploading, setUploading] = useState(false);
  const [uploadStage, setUploadStage] = useState('');
  const [isDragging, setIsDragging] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const zipInputRef = useRef<HTMLInputElement | null>(null);
  const folderInputRef = useRef<HTMLInputElement | null>(null);

  const fetchStatus = useCallback(async () => {
    setLoadingStatus(true);
    setErrorMsg(null);
    try {
      const res = await fetch('/api/site-status');
      if (!res.ok) throw new Error('Unable to check website_upload folder.');
      const data: SiteStatus = await res.json();
      setStatus(data);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Failed to load status.');
    } finally {
      setLoadingStatus(false);
    }
  }, []);

  useEffect(() => {
    fetchStatus();
  }, [fetchStatus]);

  const sendZipBlob = useCallback(async (blob: Blob, label: string) => {
    setUploading(true);
    setErrorMsg(null);
    setUploadStage(`Uploading ${label} into website_upload/ ...`);
    try {
      const res = await fetch('/api/upload-zip', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/zip',
        },
        body: blob,
      });

      const payload = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(payload.error || 'Upload failed.');
      }

      if (!payload.ready) {
        setUploadStage('');
        await fetchStatus();
        setErrorMsg(
          'Files saved into website_upload/, but no index.html file was found inside.'
        );
        return;
      }

      setUploadStage('Opening your website untouched...');
      window.location.assign('/');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Upload failed.');
      setUploadStage('');
    } finally {
      setUploading(false);
    }
  }, [fetchStatus]);

  const packAndUploadFiles = useCallback(
    async (items: CollectedFile[], label: string) => {
      if (items.length === 0) {
        setErrorMsg('No files found in the selected folder.');
        return;
      }
      setUploading(true);
      setErrorMsg(null);
      setUploadStage(`Packing ${items.length} files from ${label}...`);
      try {
        const zip = new JSZip();
        for (const item of items) {
          zip.file(item.relativePath, item.file);
        }
        const blob = await zip.generateAsync({ type: 'blob' });
        await sendZipBlob(blob, label);
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : 'Failed to pack folder.');
        setUploading(false);
        setUploadStage('');
      }
    },
    [sendZipBlob]
  );

  const handleZipChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    e.target.value = '';
    if (!file) return;
    if (!file.name.toLowerCase().endsWith('.zip')) {
      setErrorMsg('Please choose a .zip file, or use Select Folder instead.');
      return;
    }
    await sendZipBlob(file, file.name);
  };

  const handleFolderChange = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const fileList = e.target.files;
    if (!fileList || fileList.length === 0) return;

    const collected: CollectedFile[] = Array.from(fileList).map((file) => ({
      relativePath: file.webkitRelativePath || file.name,
      file,
    }));
    e.target.value = '';
    await packAndUploadFiles(collected, 'selected folder');
  };

  const handleDrop = async (e: React.DragEvent<HTMLDivElement>) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    if (uploading) return;

    const items = Array.from(e.dataTransfer.items || []);
    const entries = items
      .map((item) =>
        typeof item.webkitGetAsEntry === 'function' ? item.webkitGetAsEntry() : null
      )
      .filter((entry): entry is FileSystemEntry => entry !== null);

    if (entries.length > 0) {
      if (
        entries.length === 1 &&
        entries[0].isFile &&
        entries[0].name.toLowerCase().endsWith('.zip')
      ) {
        const file = e.dataTransfer.files?.[0];
        if (file) {
          await sendZipBlob(file, file.name);
          return;
        }
      }

      setUploading(true);
      setUploadStage('Reading dropped folder...');
      try {
        const nested = await Promise.all(
          entries.map((entry) => readEntryRecursively(entry))
        );
        const flat = nested.flat();
        await packAndUploadFiles(flat, 'dropped folder');
      } catch (err) {
        setErrorMsg(err instanceof Error ? err.message : 'Could not read dropped items.');
        setUploading(false);
        setUploadStage('');
      }
      return;
    }

    const files = Array.from(e.dataTransfer.files || []);
    if (files.length === 1 && files[0].name.toLowerCase().endsWith('.zip')) {
      await sendZipBlob(files[0], files[0].name);
    } else if (files.length > 0) {
      await packAndUploadFiles(
        files.map((file) => ({ relativePath: file.name, file })),
        'dropped files'
      );
    }
  };

  const handleClear = async () => {
    setErrorMsg(null);
    await fetch('/api/clear-site', { method: 'POST' });
    await fetchStatus();
  };

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col">
      <header className="border-b border-slate-200 bg-white">
        <div className="max-w-5xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <div className="flex items-center gap-2.5 whitespace-nowrap shrink-0">
            <FolderOpen className="w-5 h-5 text-slate-800" strokeWidth={1.75} />
            <span className="text-base font-semibold tracking-tight text-slate-900">
              Website Folder Viewer
            </span>
          </div>

          <div className="hidden sm:flex items-center gap-4 text-xs text-slate-500 font-mono">
            <span>/website_upload</span>
          </div>

          <div className="flex items-center gap-3 shrink-0">
            {status?.ready && (
              <a
                href="/"
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
              >
                <ExternalLink className="w-3.5 h-3.5" />
                Open Website
              </a>
            )}
          </div>
        </div>
      </header>

      <main className="flex-1 max-w-5xl w-full mx-auto px-6 py-10 space-y-8">
        <div className="space-y-2 max-w-2xl">
          <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-900 [text-wrap:balance]">
            I-upload o i-drop ang imong website ZIP o folder dinhi
          </h1>
          <p className="text-sm sm:text-base text-slate-600 leading-relaxed">
            Gi-andam na ang folder nga{' '}
            <code className="text-xs px-1.5 py-0.5 bg-slate-200/70 rounded text-slate-900">
              website_upload/
            </code>
            . I-upload ang imong <code className="text-xs font-mono">.zip</code> file o folder sa ubos ug awtomatiko ni siyang mo-open dinhi nga walay usbon sa design o porma.
          </p>
        </div>

        <div
          onDragOver={(e) => {
            e.preventDefault();
            if (!uploading) setIsDragging(true);
          }}
          onDragLeave={(e) => {
            e.preventDefault();
            setIsDragging(false);
          }}
          onDrop={handleDrop}
          className={`bg-white border rounded-xl p-8 sm:p-12 transition-colors ${
            isDragging
              ? 'border-blue-600 bg-blue-50/40'
              : 'border-slate-200 hover:border-slate-300'
          }`}
        >
          <div className="max-w-lg mx-auto text-center space-y-6">
            <div className="w-12 h-12 mx-auto rounded-lg bg-slate-100 border border-slate-200 flex items-center justify-center text-slate-700">
              {uploading ? (
                <Loader2 className="w-6 h-6 animate-spin text-blue-600" />
              ) : (
                <Upload className="w-6 h-6" strokeWidth={1.75} />
              )}
            </div>

            <div className="space-y-1.5">
              <h2 className="text-lg font-semibold text-slate-900">
                {uploading ? uploadStage || 'Uploading...' : 'Drop ZIP file or website folder here'}
              </h2>
              <p className="text-sm text-slate-500">
                Supports <span className="font-mono text-xs text-slate-700">.zip</span> archives or complete HTML/CSS/JS folders up to 50 MB.
              </p>
            </div>

            <div className="flex flex-wrap items-center justify-center gap-3">
              <button
                type="button"
                disabled={uploading}
                onClick={() => zipInputRef.current?.click()}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-white bg-slate-900 rounded-lg hover:bg-slate-800 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap shrink-0"
              >
                <Archive className="w-4 h-4" />
                Select .ZIP File
              </button>

              <button
                type="button"
                disabled={uploading}
                onClick={() => folderInputRef.current?.click()}
                className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-semibold text-slate-800 bg-white border border-slate-300 rounded-lg hover:bg-slate-50 disabled:opacity-50 transition-colors cursor-pointer whitespace-nowrap shrink-0"
              >
                <FolderUp className="w-4 h-4" />
                Select Folder
              </button>
            </div>

            <input
              ref={zipInputRef}
              type="file"
              accept=".zip,application/zip"
              onChange={handleZipChange}
              className="hidden"
            />

            <input
              ref={folderInputRef}
              type="file"
              multiple
              onChange={handleFolderChange}
              className="hidden"
              {...({ webkitdirectory: '', directory: '' } as Record<string, string>)}
            />
          </div>
        </div>

        {errorMsg && (
          <div
            role="alert"
            className="bg-red-50 border border-red-200 rounded-xl px-5 py-4 text-sm text-red-800 flex items-start justify-between gap-4"
          >
            <span>{errorMsg}</span>
            <button
              type="button"
              onClick={() => setErrorMsg(null)}
              className="text-xs font-medium text-red-700 hover:text-red-900 whitespace-nowrap shrink-0 cursor-pointer"
            >
              Dismiss
            </button>
          </div>
        )}

        <section className="bg-white border border-slate-200 rounded-xl overflow-hidden">
          <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
            <div className="flex items-center gap-3 text-sm">
              <span className="font-semibold text-slate-900">Folder Contents</span>
              <span className="text-slate-300" aria-hidden="true">/</span>
              <span className="font-mono text-xs text-slate-500 tabular-nums">
                {loadingStatus
                  ? 'Checking...'
                  : `${status?.fileCount ?? 0} files in website_upload/`}
              </span>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={fetchStatus}
                disabled={loadingStatus || uploading}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-slate-700 bg-white border border-slate-200 rounded-lg hover:bg-slate-50 transition-colors cursor-pointer whitespace-nowrap shrink-0"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loadingStatus ? 'animate-spin' : ''}`} />
                Refresh
              </button>

              {(status?.fileCount ?? 0) > 0 && (
                <button
                  type="button"
                  onClick={handleClear}
                  disabled={uploading}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-red-700 bg-white border border-red-200 rounded-lg hover:bg-red-50 transition-colors cursor-pointer whitespace-nowrap shrink-0"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  Clear Folder
                </button>
              )}
            </div>
          </div>

          {loadingStatus ? (
            <div className="px-6 py-8 text-sm text-slate-500">
              Checking <code className="font-mono text-xs">website_upload/</code>...
            </div>
          ) : (status?.fileCount ?? 0) === 0 ? (
            <div className="px-6 py-8 text-sm text-slate-500">
              Empty pa ang <code className="font-mono text-xs text-slate-700">website_upload/</code> folder. I-select ang imong <code className="font-mono text-xs text-slate-700">.zip</code> file o folder sa taas aron ma-open dayon ang imong website.
            </div>
          ) : (
            <div className="divide-y divide-slate-100">
              {status?.entryFile && (
                <div className="px-6 py-3.5 bg-slate-50/70 flex items-center justify-between gap-4">
                  <div className="text-xs text-slate-600">
                    Entry file detected:{' '}
                    <code className="font-mono font-medium text-slate-900">
                      {status.entryFile}
                    </code>
                  </div>
                  <a
                    href="/"
                    className="text-xs font-semibold text-blue-600 hover:text-blue-700 whitespace-nowrap shrink-0"
                  >
                    Open Website Now
                  </a>
                </div>
              )}
              <ul className="max-h-60 overflow-y-auto divide-y divide-slate-100">
                {status?.files.map((filePath) => (
                  <li
                    key={filePath}
                    className="px-6 py-2.5 text-xs font-mono text-slate-700 truncate"
                  >
                    {filePath}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </section>
      </main>
    </div>
  );
}
