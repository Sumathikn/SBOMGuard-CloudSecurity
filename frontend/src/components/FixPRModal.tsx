import React, { useState } from "react";
import { X, GitPullRequest, Copy, Check, Terminal, FileCode } from "lucide-react";
import { PatchResult } from "../types";

interface FixPRModalProps {
  patchResult: PatchResult | null;
  onClose: () => void;
}

export const FixPRModal: React.FC<FixPRModalProps> = ({ patchResult, onClose }) => {
  const [copiedDiff, setCopiedDiff] = useState(false);
  const [copiedBody, setCopiedBody] = useState(false);

  if (!patchResult) return null;

  const copyToClipboard = (text: string, setCopied: (v: boolean) => void) => {
    navigator.clipboard.writeText(text);
    setCopied(true);
    setTimeout(() => setCopied(false), 2000);
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/55 backdrop-blur-sm view-enter">
      <div className="relative w-full max-w-4xl max-h-[90vh] bg-app-card rounded-2xl border border-line shadow-panel flex flex-col overflow-hidden">
        {/* Header */}
        <div className="px-6 py-4 border-b border-line flex items-center justify-between bg-app-header">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-[var(--accent-tint)] border border-[var(--accent-border)] flex items-center justify-center text-accent-primary">
              <GitPullRequest className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-lg font-bold text-ink-primary flex items-center gap-2.5">
                Automated Security Fix PR Generator
                <span className="text-xs font-semibold px-2.5 py-0.5 rounded-full sev-badge-success">
                  {patchResult.modifications_count} Patches
                </span>
              </h3>
              <p className="text-sm text-ink-secondary">
                Ready-to-merge unified diff targeting <code className="text-accent-primary font-mono">{patchResult.target_file}</code>
              </p>
            </div>
          </div>

          <button
            onClick={onClose}
            className="p-2 rounded-lg text-ink-secondary hover:text-ink-primary hover:bg-app-elevated transition cursor-pointer"
          >
            <X className="w-5 h-5" />
          </button>
        </div>

        {/* Modal Body */}
        <div className="p-6 space-y-6 overflow-y-auto flex-1 font-sans">
          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-sm font-semibold text-ink-primary">Pull Request Details</span>
              <button
                onClick={() => copyToClipboard(patchResult.pr_body, setCopiedBody)}
                className="text-xs text-accent-primary hover:text-accent-secondary flex items-center gap-1.5 font-mono cursor-pointer"
              >
                {copiedBody ? <Check className="w-4 h-4 text-severity-success" /> : <Copy className="w-4 h-4" />}
                {copiedBody ? "Copied PR Body" : "Copy PR Description"}
              </button>
            </div>
            <div className="p-4 rounded-xl bg-app-main border border-line space-y-2">
              <div className="text-sm font-bold text-ink-primary font-mono">{patchResult.pr_title}</div>
              <div className="text-sm text-ink-secondary font-mono whitespace-pre-wrap leading-relaxed max-h-40 overflow-y-auto">
                {patchResult.pr_body}
              </div>
            </div>
          </div>

          <div className="space-y-2">
            <div className="flex items-center justify-between">
              <span className="text-sm font-semibold text-ink-primary flex items-center gap-2">
                <FileCode className="w-4 h-4 text-accent-primary" />
                Unified Git Patch (<code className="text-accent-secondary font-mono">{patchResult.target_file}</code>)
              </span>
              <button
                onClick={() => copyToClipboard(patchResult.unified_diff, setCopiedDiff)}
                className="text-xs text-accent-primary hover:text-accent-secondary flex items-center gap-1.5 font-mono cursor-pointer"
              >
                {copiedDiff ? <Check className="w-4 h-4 text-severity-success" /> : <Copy className="w-4 h-4" />}
                {copiedDiff ? "Copied Patch!" : "Copy Git Patch"}
              </button>
            </div>

            <div className="p-4 rounded-xl bg-app-table-header text-ink-primary font-mono text-sm border border-line max-h-64 overflow-y-auto">
              {patchResult.unified_diff ? (
                <pre className="whitespace-pre">
                  {patchResult.unified_diff.split("\n").map((line, idx) => {
                    let color = "text-ink-secondary";
                    if (line.startsWith("+")) color = "text-severity-success font-bold bg-[#34D399]/10 px-1 rounded";
                    if (line.startsWith("-")) color = "text-severity-critical font-bold bg-[#F43F5E]/10 px-1 rounded";
                    if (line.startsWith("@")) color = "text-accent-primary";
                    return (
                      <div key={idx} className={color}>
                        {line}
                      </div>
                    );
                  })}
                </pre>
              ) : (
                <span className="text-ink-secondary italic">No diff detected in target file.</span>
              )}
            </div>
          </div>

          <div className="p-4 rounded-xl bg-app-main border border-line text-sm text-ink-secondary flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-accent-primary" />
              <span>Apply locally via CLI:</span>
              <code className="text-accent-primary bg-app-card px-2.5 py-0.5 rounded font-mono border border-line">
                git apply patch.diff
              </code>
            </div>
            <button
              onClick={onClose}
              className="px-4 py-2 rounded-lg bg-accent-primary hover:bg-accent-secondary text-[var(--text-on-accent)] font-bold transition cursor-pointer"
            >
              Done
            </button>
          </div>
        </div>
      </div>
    </div>
  );
};
