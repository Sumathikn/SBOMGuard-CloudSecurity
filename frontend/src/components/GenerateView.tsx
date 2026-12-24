import React, { useState, useRef, useCallback } from "react";
import {
  UploadCloud,
  FileCheck2,
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
  Download,
  ClipboardPaste,
  FileUp,
  Globe,
  Zap,
  Loader2,
  FileText,
  Package,
  Coffee,
  ExternalLink,
  Search,
  Compass,
} from "lucide-react";
import { api } from "../services/api";
import { SBOMFormat } from "../types";

interface GenerateViewProps {
  onSuccess: () => void;
  onNavigateToScan: (sbomId: string) => void;
}

type InputMode = "web" | "paste" | "url" | "upload";

const SAMPLE_MANIFESTS: Record<string, { filename: string; label: string; icon: React.ReactNode; content: string }> = {
  python: {
    filename: "requirements.txt",
    label: "Python",
    icon: <FileText className="w-4 h-4" />,
    content: `flask==2.3.0
requests==2.28.1
numpy==1.24.0
django==4.2.1
pillow==10.3.0
cryptography==41.0.3
sqlalchemy==2.0.20
celery==5.3.1
redis==4.6.0
gunicorn==21.2.0`,
  },
  nodejs: {
    filename: "package.json",
    label: "Node.js",
    icon: <Package className="w-4 h-4" />,
    content: JSON.stringify(
      {
        name: "sample-app",
        version: "1.0.0",
        dependencies: {
          express: "^4.18.2",
          axios: "^1.6.5",
          lodash: "^4.17.21",
          jsonwebtoken: "^9.0.0",
          mongoose: "^7.4.0",
          cors: "^2.8.5",
          dotenv: "^16.3.1",
          bcryptjs: "^2.4.3",
          helmet: "^7.0.0",
          "socket.io": "^4.7.2",
        },
      },
      null,
      2
    ),
  },
  java: {
    filename: "pom.xml",
    label: "Java",
    icon: <Coffee className="w-4 h-4" />,
    content: `<dependencies>
  <dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-web</artifactId>
    <version>3.1.2</version>
  </dependency>
  <dependency>
    <groupId>org.springframework.boot</groupId>
    <artifactId>spring-boot-starter-security</artifactId>
    <version>3.1.2</version>
  </dependency>
  <dependency>
    <groupId>com.fasterxml.jackson.core</groupId>
    <artifactId>jackson-databind</artifactId>
    <version>2.15.2</version>
  </dependency>
  <dependency>
    <groupId>org.apache.logging.log4j</groupId>
    <artifactId>log4j-core</artifactId>
    <version>2.20.0</version>
  </dependency>
</dependencies>`,
  },
};

export const GenerateView: React.FC<GenerateViewProps> = ({ onSuccess, onNavigateToScan }) => {
  const [inputMode, setInputMode] = useState<InputMode>("web");
  const [file, setFile] = useState<File | null>(null);
  const [manifestText, setManifestText] = useState("");
  const [manifestFilename, setManifestFilename] = useState("requirements.txt");
  const [format, setFormat] = useState<SBOMFormat>("cyclonedx");
  const [projectName, setProjectName] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<any | null>(null);

  const [customWebUrl, setCustomWebUrl] = useState("");
  const [customRepoQuery, setCustomRepoQuery] = useState("");
  const [customRepoFile, setCustomRepoFile] = useState("requirements.txt");
  const [fetchingWebFile, setFetchingWebFile] = useState(false);

  const [isDragging, setIsDragging] = useState(false);
  const dropRef = useRef<HTMLLabelElement>(null);
  const manifestEditorRef = useRef<HTMLDivElement>(null);

  const openInBrowser = (url: string = "https://www.google.com", browserName: string = "Google Chrome") => {
    api.openInSystemBrowser(url, browserName);
  };

  const handleFetchFromWeb = async (url: string, repoName?: string, filename?: string) => {
    setFetchingWebFile(true);
    setError(null);
    try {
      const data = await api.fetchManifestFromUrl(url, filename);
      setManifestText(data.content);
      const cleanFilename = filename || data.filename || "manifest.txt";
      setManifestFilename(cleanFilename);
      if (!projectName) {
        setProjectName(repoName || cleanFilename.split(".")[0]);
      }
    } catch (err: any) {
      setError(`Could not fetch from website (${err.message || "Network error"}). You can copy the file contents from your browser and paste below.`);
    } finally {
      setFetchingWebFile(false);
    }
  };

  const handleCustomRepoFetch = () => {
    const query = customRepoQuery.trim();
    if (!query) {
      setError("Please enter a valid GitHub repo or manifest URL (e.g. https://github.com/owner/repo or raw file URL).");
      return;
    }
    const normalized =
      query.startsWith("http://") || query.startsWith("https://")
        ? query
        : query.includes("/") && !query.split("/")[0].includes(".")
        ? `https://github.com/${query.replace(/^\/+/, "")}`
        : `https://${query}`;

    const repoMatch = normalized.match(/github\.com\/[^/]+\/([^/]+)/i);
    const inferredProject = repoMatch ? repoMatch[1].replace(/\.git$/i, "") : undefined;
    handleFetchFromWeb(normalized, inferredProject, customRepoFile);
  };

  const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
    if (e.target.files && e.target.files[0]) {
      const selected = e.target.files[0];
      setFile(selected);
      if (!projectName) {
        setProjectName(selected.name.split(".")[0]);
      }
      setError(null);
    }
    e.target.value = "";
  };

  const handleDragOver = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(true);
  }, []);

  const handleDragLeave = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
  }, []);

  const handleDrop = useCallback((e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files[0]) {
      const dropped = e.dataTransfer.files[0];
      setFile(dropped);
      if (!projectName) {
        setProjectName(dropped.name.split(".")[0]);
      }
      setError(null);
    }
  }, [projectName]);

  const loadSample = (key: string) => {
    const sample = SAMPLE_MANIFESTS[key];
    if (sample) {
      setManifestText(sample.content);
      setManifestFilename(sample.filename);
      setInputMode("paste");
      setError(null);
      if (!projectName) {
        setProjectName(`sample-${key}-app`);
      }
    }
  };

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();

    let fileToSend: File;

    if (inputMode === "upload") {
      if (!file) {
        setError("Please select a manifest file to upload from your local system.");
        return;
      }
      fileToSend = file;
    } else {
      if (!manifestText.trim()) {
        setError("Please select a file from the web or enter manifest content.");
        return;
      }
      const blob = new Blob([manifestText], { type: "text/plain" });
      fileToSend = new File([blob], manifestFilename, { type: "text/plain" });
    }

    setLoading(true);
    setError(null);

    try {
      const sbomData = await api.generateSBOM(fileToSend, format, projectName || undefined);
      if (!sbomData || typeof sbomData !== "object") {
        setError("SBOM generation returned unexpected data format.");
        return;
      }
      setResult(sbomData);
      onSuccess();
    } catch (err: any) {
      setError(err?.response?.data?.detail || err.message || "Failed to generate SBOM");
    } finally {
      setLoading(false);
    }
  };

  const downloadSBOM = () => {
    if (!result) return;
    const blob = new Blob([JSON.stringify(result.document || result, null, 2)], {
      type: "application/json",
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${result.name || "sbom"}-${result.format}.json`;
    a.click();
  };

  const inputModes: { id: InputMode; label: string; icon: React.ReactNode; desc: string }[] = [
    { id: "web", label: "Browse the Web", icon: <Globe className="w-4 h-4 text-accent-primary" />, desc: "Search and fetch from websites" },
    { id: "paste", label: "Paste Manifest", icon: <ClipboardPaste className="w-4 h-4" />, desc: "Paste file content directly" },
    { id: "url", label: "Load from URL", icon: <Compass className="w-4 h-4" />, desc: "Fetch raw URL" },
    { id: "upload", label: "Local File Upload", icon: <FileUp className="w-4 h-4" />, desc: "Upload from system" },
  ];

  return (
    <div className="w-full space-y-6">
      {/* Header */}
      <div>
        <h1 className="text-[28px] lg:text-[30px] font-extrabold text-ink-primary flex items-center gap-2.5">
          <UploadCloud className="w-6 h-6 text-accent-primary" />
          Automated SBOM Generator
        </h1>
        <p className="text-[15px] text-ink-secondary mt-1">
          Browse the web to locate dependency files or upload local manifests (.txt, .json, .xml) to generate standard CycloneDX, SPDX, and SWID SBOMs.
        </p>
      </div>

      {/* Quick Start Samples Bar */}
      <div className="glass-card rounded-2xl p-5 space-y-3.5">
        <div className="flex items-center justify-between flex-wrap gap-2">
          <div className="flex items-center gap-2">
            <Zap className="w-4 h-4 text-severity-medium" />
            <span className="text-sm font-bold text-ink-primary uppercase tracking-wider">Quick Start Samples</span>
          </div>
          <span className="text-xs text-ink-secondary">Pre-built manifests with CVE vulnerabilities</span>
        </div>
        <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
          {Object.entries(SAMPLE_MANIFESTS).map(([key, sample]) => (
            <button
              key={key}
              type="button"
              onClick={() => loadSample(key)}
              className="flex items-center gap-3 px-4 py-3 rounded-xl bg-app-main border border-line hover:border-accent-primary hover:bg-app-elevated text-sm font-medium text-ink-primary transition cursor-pointer group min-w-0"
            >
              <span className="text-ink-secondary group-hover:text-accent-primary transition shrink-0">{sample.icon}</span>
              <div className="text-left min-w-0 flex-1">
                <div className="font-semibold text-ink-primary truncate">{sample.label}</div>
                <div className="text-xs text-ink-secondary font-mono truncate">{sample.filename}</div>
              </div>
            </button>
          ))}
        </div>
      </div>

      <div ref={manifestEditorRef} className="glass-card rounded-2xl p-6 space-y-6">
        <form onSubmit={handleGenerate} className="space-y-6">

          {/* Input Mode Selector */}
          <div className="space-y-2.5">
            <label className="text-sm font-semibold text-ink-primary block">
              Select Input Method:
            </label>
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
              {inputModes.map((mode) => (
                <button
                  key={mode.id}
                  type="button"
                  onClick={() => setInputMode(mode.id)}
                  className={`flex flex-col items-center justify-center gap-1.5 px-4 py-3.5 rounded-xl border text-sm font-semibold transition cursor-pointer text-center ${
                    inputMode === mode.id
                      ? "control-active"
                      : "bg-app-main text-ink-secondary border-line hover:text-ink-primary hover:bg-app-elevated"
                  }`}
                >
                  <span className="flex items-center justify-center gap-2">
                    <span className="shrink-0">{mode.icon}</span>
                    <span>{mode.label}</span>
                  </span>
                  <span className="text-xs font-normal text-ink-secondary control-subtext">{mode.desc}</span>
                </button>
              ))}
            </div>
          </div>

          {/* MODE 1: BROWSE WEB */}
          {inputMode === "web" && (
            <div className="space-y-5">
              {/* Browser Options Bar: Chrome, Firefox, Safari */}
              <div className="p-5 rounded-2xl bg-[var(--accent-tint)] border border-[var(--accent-border)] space-y-4 overflow-hidden">
                <div className="flex items-start gap-3.5 min-w-0">
                  <div className="w-11 h-11 rounded-xl bg-app-card border border-[var(--accent-border)] flex items-center justify-center text-accent-primary shrink-0">
                    <Globe className="w-5 h-5" />
                  </div>
                  <div className="min-w-0 flex-1">
                    <h3 className="text-lg font-bold text-ink-primary">
                      Browse the Web for Manifest Files
                    </h3>
                    <p className="text-sm text-ink-secondary mt-0.5 leading-relaxed">
                      Click to launch Google Chrome, Firefox, or Safari to search for dependency files online (.txt, .json, .xml)
                    </p>
                  </div>
                </div>

                <div className="flex flex-wrap items-center gap-2.5 sm:pl-[58px]">
                  <button
                    type="button"
                    onClick={() => openInBrowser("https://www.google.com", "Google Chrome")}
                    className="px-4 py-2.5 rounded-xl btn-gradient text-sm shadow-card flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                  >
                    <span>Open in Chrome</span>
                    <ExternalLink className="w-4 h-4 shrink-0" />
                  </button>
                  <button
                    type="button"
                    onClick={() => openInBrowser("https://www.google.com", "Firefox")}
                    className="px-4 py-2.5 rounded-xl btn-gradient text-sm shadow-card flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                  >
                    <span>Open in Firefox</span>
                    <ExternalLink className="w-4 h-4 shrink-0" />
                  </button>
                  <button
                    type="button"
                    onClick={() => openInBrowser("https://www.google.com", "Safari")}
                    className="px-4 py-2.5 rounded-xl btn-gradient text-sm shadow-card flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                  >
                    <span>Open in Safari</span>
                    <ExternalLink className="w-4 h-4 shrink-0" />
                  </button>
                </div>
              </div>

              {/* Direct Web Manifest URL Fetch */}
              <div className="p-5 rounded-xl bg-app-main border border-line space-y-3 overflow-hidden">
                <label className="text-sm font-semibold text-ink-primary flex items-center justify-between flex-wrap gap-2">
                  <span className="flex items-center gap-2 font-bold">
                    <Globe className="w-4 h-4 text-accent-primary shrink-0" />
                    Enter Manifest Web URL:
                  </span>
                  <span className="text-xs text-ink-secondary font-normal">Supports .txt, .json, .xml manifests</span>
                </label>
                <div className="flex flex-col lg:flex-row gap-2.5">
                  <div className="flex-1 min-w-0 relative">
                    <Search className="w-4 h-4 text-ink-muted absolute left-3.5 top-1/2 -translate-y-1/2" />
                    <input
                      type="text"
                      value={customRepoQuery}
                      onChange={(e) => setCustomRepoQuery(e.target.value)}
                      onKeyDown={(e) => {
                        if (e.key === "Enter") {
                          e.preventDefault();
                          handleCustomRepoFetch();
                        }
                      }}
                      placeholder="https://example.com/path/to/requirements.txt"
                      className="w-full min-w-0 pl-10 pr-3.5 py-2.5 bg-app-card text-sm font-mono text-ink-primary rounded-xl border border-line focus:outline-none focus:border-accent-primary focus:ring-2 focus:ring-accent-primary/20 placeholder:text-ink-muted"
                    />
                  </div>
                  <div className="flex flex-col sm:flex-row gap-2.5 lg:shrink-0">
                    <select
                      value={customRepoFile}
                      onChange={(e) => setCustomRepoFile(e.target.value)}
                      className="w-full sm:w-auto bg-app-card text-sm text-ink-primary rounded-xl px-3.5 py-2.5 border border-line font-mono"
                    >
                      <option value="requirements.txt" className="bg-app-main">requirements.txt (.txt)</option>
                      <option value="package.json" className="bg-app-main">package.json (.json)</option>
                      <option value="pom.xml" className="bg-app-main">pom.xml (.xml)</option>
                    </select>
                    <button
                      type="button"
                      onClick={handleCustomRepoFetch}
                      disabled={fetchingWebFile || !customRepoQuery.trim()}
                      className="w-full sm:w-auto justify-center px-5 py-2.5 rounded-xl btn-gradient text-sm shadow-card disabled:opacity-50 cursor-pointer flex items-center gap-1.5 whitespace-nowrap shrink-0"
                    >
                      {fetchingWebFile ? <Loader2 className="w-4 h-4 animate-spin" /> : <Download className="w-4 h-4" />}
                      <span>Fetch File</span>
                    </button>
                  </div>
                </div>
              </div>

              {manifestText && (
                <div className="p-5 rounded-xl bg-app-main border border-[var(--accent-border)] space-y-3">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
                    <div className="flex items-center flex-wrap gap-2 min-w-0">
                      <CheckCircle2 className="w-4 h-4 text-[var(--sev-success-text)] shrink-0" />
                      <span className="text-sm font-bold text-[var(--sev-success-text)]">
                        Manifest Selected from Web:
                      </span>
                      <code className="px-2.5 py-0.5 rounded-md bg-app-card border border-line font-mono text-xs font-semibold text-ink-primary">
                        {manifestFilename}
                      </code>
                    </div>
                    <span className="text-xs font-mono font-semibold px-2.5 py-1 rounded-md bg-app-card border border-line text-ink-secondary whitespace-nowrap shrink-0 self-start sm:self-auto">
                      {manifestText.split("\n").filter(Boolean).length} lines loaded
                    </span>
                  </div>
                  <textarea
                    rows={6}
                    value={manifestText}
                    onChange={(e) => setManifestText(e.target.value)}
                    className="w-full bg-app-table-header font-mono text-sm text-ink-primary p-3.5 rounded-lg border border-line focus:outline-none focus:border-accent-primary resize-y"
                  />
                </div>
              )}
            </div>
          )}

          {/* MODE 2: PASTE MANIFEST */}
          {inputMode === "paste" && (
            <div className="space-y-4">
              <div className="space-y-1.5">
                <label className="text-sm font-semibold text-ink-primary block">
                  Manifest Filename:
                </label>
                <select
                  value={manifestFilename}
                  onChange={(e) => {
                    setManifestFilename(e.target.value);
                    if (!projectName) setProjectName(e.target.value.split(".")[0]);
                  }}
                  className="w-full bg-app-main text-sm text-ink-primary rounded-xl px-4 py-3 border border-line focus:outline-none focus:border-accent-primary font-mono"
                >
                  <option value="requirements.txt" className="bg-app-main">requirements.txt (.txt - Python)</option>
                  <option value="package.json" className="bg-app-main">package.json (.json - Node.js)</option>
                  <option value="pom.xml" className="bg-app-main">pom.xml (.xml - Java/Maven)</option>
                </select>
              </div>
              <div className="space-y-1.5">
                <label className="text-sm font-semibold text-ink-primary block">
                  Paste Manifest Content:
                </label>
                <textarea
                  rows={10}
                  value={manifestText}
                  onChange={(e) => setManifestText(e.target.value)}
                  className="w-full bg-app-main font-mono text-sm text-ink-primary p-4 rounded-xl border border-line focus:outline-none focus:border-accent-primary resize-y placeholder:text-ink-muted"
                  placeholder={
                    manifestFilename === "package.json"
                      ? `{\n  "dependencies": {\n    "express": "^4.18.2",\n    "axios": "^1.6.5"\n  }\n}`
                      : manifestFilename === "pom.xml"
                      ? `<dependencies>\n  <dependency>\n    <groupId>org.springframework</groupId>\n    <artifactId>spring-core</artifactId>\n    <version>5.3.20</version>\n  </dependency>\n</dependencies>`
                      : `flask==2.3.0\nrequests==2.28.1\nnumpy==1.24.0\ndjango==4.2.1`
                  }
                />
              </div>
            </div>
          )}

          {/* MODE 3: DIRECT URL */}
          {inputMode === "url" && (
            <div className="space-y-4">
              <div className="space-y-1.5">
                <label className="text-sm font-semibold text-ink-primary block">
                  Raw File URL:
                </label>
                <p className="text-xs text-ink-secondary">
                  Paste any public raw file URL (supports <code className="font-mono text-accent-primary">.txt</code>, <code className="font-mono text-accent-primary">.json</code>, <code className="font-mono text-accent-primary">.xml</code>)
                </p>
                <div className="flex flex-col sm:flex-row gap-2.5">
                  <input
                    type="url"
                    value={customWebUrl}
                    onChange={(e) => setCustomWebUrl(e.target.value)}
                    onKeyDown={(e) => {
                      if (e.key === "Enter") {
                        e.preventDefault();
                        if (customWebUrl.trim()) handleFetchFromWeb(customWebUrl);
                      }
                    }}
                    placeholder="https://example.com/manifest/requirements.txt"
                    className="flex-1 min-w-0 bg-app-main text-sm text-ink-primary rounded-xl px-4 py-3 border border-line focus:outline-none focus:border-accent-primary font-mono placeholder:text-ink-muted"
                  />
                  <button
                    type="button"
                    onClick={() => handleFetchFromWeb(customWebUrl)}
                    disabled={fetchingWebFile || !customWebUrl.trim()}
                    className="w-full sm:w-auto justify-center px-5 py-3 rounded-xl btn-gradient text-sm shadow-card disabled:opacity-50 cursor-pointer flex items-center gap-2 shrink-0 whitespace-nowrap"
                  >
                    {fetchingWebFile ? (
                      <>
                        <Loader2 className="w-4 h-4 animate-spin" />
                        Fetching...
                      </>
                    ) : (
                      <>
                        <Globe className="w-4 h-4" />
                        Fetch
                      </>
                    )}
                  </button>
                </div>
              </div>

              {manifestText && (
                <div className="space-y-1.5">
                  <label className="text-sm font-semibold text-[var(--sev-success-text)] flex items-center gap-1.5">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    Content fetched successfully — {manifestFilename}
                  </label>
                  <textarea
                    rows={6}
                    value={manifestText}
                    onChange={(e) => setManifestText(e.target.value)}
                    className="w-full bg-app-main font-mono text-sm text-ink-primary p-4 rounded-xl border border-[#34D399]/40 focus:outline-none focus:border-accent-primary resize-y"
                  />
                </div>
              )}
            </div>
          )}

          {/* MODE 4: LOCAL FILE UPLOAD */}
          {inputMode === "upload" && (
            <div className="space-y-3.5">
              <div className="p-3.5 rounded-xl bg-[var(--accent-tint)] border border-[var(--accent-border)] flex items-center justify-between text-sm text-ink-primary">
                <span className="flex items-center gap-2">
                  <Globe className="w-4 h-4 text-accent-primary" />
                  Want to select directly from websites instead of local files?
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setInputMode("web");
                    openInBrowser("https://www.google.com");
                  }}
                  className="px-3 py-1.5 rounded-lg bg-accent-primary hover:bg-accent-secondary text-[var(--text-on-accent)] font-bold text-xs transition cursor-pointer flex items-center gap-1.5"
                >
                  <Globe className="w-3.5 h-3.5" />
                  Browse the Web ↗
                </button>
              </div>

              <label className="text-sm font-semibold text-ink-primary block">
                Select Dependency Manifest from Local System:
              </label>
              <label
                ref={dropRef}
                htmlFor="manifest-file-input"
                onDragOver={handleDragOver}
                onDragLeave={handleDragLeave}
                onDrop={handleDrop}
                className={`block border-2 border-dashed rounded-2xl p-10 text-center transition cursor-pointer relative select-none ${
                  isDragging
                    ? "border-accent-primary bg-[var(--accent-tint)] scale-[1.01]"
                    : file
                    ? "border-[var(--accent-border)] bg-[var(--accent-tint)]"
                    : "border-line hover:border-accent-primary bg-app-main"
                }`}
              >
                <input
                  id="manifest-file-input"
                  type="file"
                  onChange={handleFileChange}
                  className="sr-only"
                  accept=".txt,.json,.xml,text/plain,application/json,application/xml,text/xml"
                />

                {isDragging ? (
                  <>
                    <UploadCloud className="w-12 h-12 text-accent-primary mx-auto mb-3 animate-bounce" />
                    <div className="text-base font-bold text-accent-primary">Drop your manifest file here</div>
                  </>
                ) : file ? (
                  <>
                    <FileCheck2 className="w-11 h-11 text-accent-primary mx-auto mb-2" />
                    <div className="text-base font-bold text-accent-primary">{file.name}</div>
                    <p className="text-sm text-ink-secondary mt-1">
                      {(file.size / 1024).toFixed(1)} KB • Click to choose a different file
                    </p>
                  </>
                ) : (
                  <>
                    <UploadCloud className="w-11 h-11 text-accent-primary mx-auto mb-2" />
                    <div className="text-base font-semibold text-ink-primary">
                      Click to choose a local file, or drop file here
                    </div>
                    <p className="text-sm text-ink-secondary mt-1">
                      Supported formats:{" "}
                      <code className="text-accent-primary font-mono">.txt</code> (requirements.txt),{" "}
                      <code className="text-accent-primary font-mono">.json</code> (package.json),{" "}
                      <code className="text-accent-primary font-mono">.xml</code> (pom.xml)
                    </p>
                    <div className="mt-4 pt-3 border-t border-line flex items-center justify-center gap-3">
                      <span className="text-xs text-ink-secondary">Looking for online files?</span>
                      <button
                        type="button"
                        onClick={(e) => {
                          e.preventDefault();
                          e.stopPropagation();
                          setInputMode("web");
                          openInBrowser("https://www.google.com");
                        }}
                        className="px-3.5 py-1.5 rounded-lg bg-accent-primary hover:bg-accent-secondary text-[var(--text-on-accent)] font-bold text-xs transition cursor-pointer shadow-card flex items-center gap-1.5"
                      >
                        <Globe className="w-3.5 h-3.5" />
                        Browse the Web ↗
                      </button>
                    </div>
                  </>
                )}
              </label>
            </div>
          )}

          {/* Format and Project Name */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            <div className="space-y-2 lg:col-span-7">
              <label className="text-sm font-semibold text-ink-primary block">Output Format Standard:</label>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                <button
                  type="button"
                  onClick={() => setFormat("cyclonedx")}
                  className={`px-3.5 py-3 rounded-xl border text-sm font-semibold transition cursor-pointer ${
                    format === "cyclonedx"
                      ? "control-active"
                      : "bg-app-main text-ink-secondary border-line hover:text-ink-primary hover:bg-app-elevated"
                  }`}
                >
                  CycloneDX v1.5
                </button>
                <button
                  type="button"
                  onClick={() => setFormat("spdx")}
                  className={`px-3.5 py-3 rounded-xl border text-sm font-semibold transition cursor-pointer ${
                    format === "spdx"
                      ? "control-active"
                      : "bg-app-main text-ink-secondary border-line hover:text-ink-primary hover:bg-app-elevated"
                  }`}
                >
                  SPDX v2.3
                </button>
                <button
                  type="button"
                  onClick={() => setFormat("swid")}
                  className={`px-3.5 py-3 rounded-xl border text-sm font-semibold transition cursor-pointer ${
                    format === "swid"
                      ? "control-active"
                      : "bg-app-main text-ink-secondary border-line hover:text-ink-primary hover:bg-app-elevated"
                  }`}
                >
                  SWID (ISO 19770-2)
                </button>
              </div>
            </div>

            <div className="space-y-2 lg:col-span-5">
              <label className="text-sm font-semibold text-ink-primary block">Project / Artifact Name:</label>
              <input
                type="text"
                placeholder="e.g. backend-api or auth-service"
                value={projectName}
                onChange={(e) => setProjectName(e.target.value)}
                className="w-full bg-app-main text-sm text-ink-primary rounded-xl px-4 py-3 border border-line focus:outline-none focus:border-accent-primary focus:ring-2 focus:ring-accent-primary/20 placeholder:text-ink-muted"
              />
            </div>
          </div>

          {error && (
            <div className="p-4 rounded-xl sev-badge-critical text-sm flex items-center gap-2">
              <AlertTriangle className="w-4 h-4 text-severity-critical shrink-0" />
              <span>{error}</span>
            </div>
          )}

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={loading || (inputMode === "upload" ? !file : !manifestText.trim())}
              className="px-6 py-3 rounded-xl btn-gradient text-[15px] shadow-card disabled:opacity-50 cursor-pointer flex items-center gap-2"
            >
              {loading ? (
                <>
                  <Loader2 className="w-4 h-4 animate-spin" />
                  Parsing &amp; Generating...
                </>
              ) : (
                "Generate & Store SBOM"
              )}
            </button>
          </div>
        </form>

        {/* Success Preview */}
        {result && (
          <div className="p-6 rounded-2xl bg-app-main border border-[var(--accent-border)] space-y-4">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-2">
                <CheckCircle2 className="w-5 h-5 text-severity-success" />
                <h3 className="text-lg font-bold text-ink-primary">
                  SBOM Generated Successfully: {result.name || projectName || "Artifact"}
                </h3>
              </div>
              <span className="text-sm font-bold text-accent-primary uppercase font-mono">
                {result.format}
              </span>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5 text-sm font-mono">
              <div className="p-3.5 rounded-xl bg-app-card border border-line min-w-0 overflow-hidden">
                <span className="text-ink-secondary block text-xs mb-0.5">TOTAL COMPONENTS</span>
                <span className="text-xl font-bold text-ink-primary tabular-nums">
                  {result.component_count ?? result.components?.length ?? 0}
                </span>
              </div>
              <div className="p-3.5 rounded-xl bg-app-card border border-line">
                <span className="text-ink-secondary block text-xs mb-0.5">QUALITY SCORE</span>
                <span className="text-xl font-bold text-severity-success tabular-nums">
                  {result.quality_score !== undefined ? `${result.quality_score}%` : "—"}
                </span>
              </div>
              <div className="p-3.5 rounded-xl bg-app-card border border-line">
                <span className="text-ink-secondary block text-xs mb-0.5">MANIFEST TYPE</span>
                <span className="text-ink-primary font-semibold">
                  {result.manifest_type || "unknown"}
                </span>
              </div>
              <div className="p-3.5 rounded-xl bg-app-card border border-line">
                <span className="text-ink-secondary block text-xs mb-0.5">RECORD ID</span>
                <span
                  className="text-ink-secondary truncate block font-mono"
                  title={result.sbom_id || result.id}
                >
                  {result.sbom_id || result.id || "—"}
                </span>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-end gap-3 pt-2">
              {result.format === "swid" && (result.sbom_id || result.id) && (
                <a
                  href={`/api/v1/sbom/download/${result.sbom_id || result.id}?as_xml=true`}
                  className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-app-elevated hover:border-accent-primary text-sm font-medium text-ink-primary border border-line transition cursor-pointer"
                >
                  <Download className="w-4 h-4 text-accent-primary" />
                  Download SWID XML
                </a>
              )}
              <button
                onClick={downloadSBOM}
                className="flex items-center gap-2 px-4 py-2.5 rounded-xl bg-app-elevated hover:border-accent-primary text-sm font-medium text-ink-primary border border-line transition cursor-pointer"
              >
                <Download className="w-4 h-4 text-accent-primary" />
                Download JSON
              </button>
              <button
                onClick={() => onNavigateToScan(result.sbom_id || result.id)}
                className="flex items-center gap-2 px-5 py-2.5 rounded-xl btn-gradient text-sm shadow-card cursor-pointer"
              >
                <ShieldAlert className="w-4 h-4" />
                Scan For Vulnerabilities
              </button>
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
