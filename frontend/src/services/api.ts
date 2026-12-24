import {
  DashboardStats,
  SBOM,
  SBOMFormat,
  ScanResult,
  SBOMDiff,
  RemediationGuidance,
  PatchResult,
  CloudScan,
  CloudGateResult,
  CloudSecuritySummary,
  IaCHardenResult,
} from "../types";

const BASE_URL = "";

async function handleResponse<T>(res: Response): Promise<T> {
  if (!res.ok) {
    let errorMsg = `HTTP Error ${res.status}: ${res.statusText}`;
    try {
      const errJson = await res.json();
      if (errJson.detail) {
        errorMsg = typeof errJson.detail === "string" ? errJson.detail : JSON.stringify(errJson.detail);
      }
    } catch {
      // ignore
    }
    throw new Error(errorMsg);
  }
  return res.json();
}

export const api = {
  // ─── Dashboard ─────────────────────────────────────────────────────────────
  async getDashboardStats(): Promise<DashboardStats> {
    const res = await fetch(`${BASE_URL}/api/v1/dashboard/stats`);
    const data = await handleResponse<{ status: string; data: DashboardStats }>(res);
    return data.data;
  },

  // ─── SBOM ──────────────────────────────────────────────────────────────────
  async generateSBOM(
    file: File,
    format: SBOMFormat = "cyclonedx",
    projectName?: string
  ): Promise<any> {
    const formData = new FormData();
    formData.append("file", file);
    formData.append("format", format);
    if (projectName) formData.append("project_name", projectName);

    const res = await fetch(`${BASE_URL}/api/v1/sbom/generate`, {
      method: "POST",
      body: formData,
    });
    const json = await handleResponse<{ status: string; message?: string; data: any }>(res);
    // The backend wraps the result in { status, message, data: { sbom_id, component_count, ... } }
    // Return the inner data object directly
    return json.data ?? json;
  },

  async listSBOMs(): Promise<SBOM[]> {
    const res = await fetch(`${BASE_URL}/api/v1/sbom/list`, { cache: "no-store" });
    const data = await handleResponse<{ status: string; data: SBOM[] }>(res);
    return data.data;
  },

  async getSBOM(id: string): Promise<SBOM> {
    const res = await fetch(`${BASE_URL}/api/v1/sbom/${id}`);
    const data = await handleResponse<{ status: string; data: SBOM }>(res);
    return data.data;
  },

  async fetchManifestFromUrl(
    url: string,
    filename?: string
  ): Promise<{ filename: string; content: string; source_url: string }> {
    const res = await fetch(`${BASE_URL}/api/v1/sbom/fetch-url`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ url, filename }),
    });
    const data = await handleResponse<{ status: string; data: { filename: string; content: string; source_url: string } }>(res);
    return data.data;
  },

  async openInSystemBrowser(
    url: string = "https://www.google.com",
    browser: string = "Google Chrome"
  ): Promise<any> {
    try {
      const res = await fetch(`${BASE_URL}/api/v1/sbom/open-browser`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ url, browser }),
      });
      return await res.json();
    } catch {
      return { status: "error" };
    }
  },

  async deleteSBOM(id: string): Promise<boolean> {
    const res = await fetch(`${BASE_URL}/api/v1/sbom/${id}`, {
      method: "DELETE",
    });
    await handleResponse(res);
    return true;
  },

  async compareSBOMs(sbomAId: string, sbomBId: string): Promise<SBOMDiff> {
    const res = await fetch(`${BASE_URL}/api/v1/sbom/compare`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        sbom_a_id: sbomAId,
        sbom_b_id: sbomBId,
      }),
    });
    const data = await handleResponse<{ status: string; data: SBOMDiff }>(res);
    return data.data;
  },

  // ─── Vulnerability ─────────────────────────────────────────────────────────
  async scanSBOM(sbomId: string): Promise<ScanResult> {
    const res = await fetch(`${BASE_URL}/api/v1/vulnerability/scan/${sbomId}`, {
      method: "POST",
    });
    const data = await handleResponse<{ status: string; data: ScanResult }>(res);
    return data.data;
  },

  async getScanResult(scanId: string): Promise<ScanResult> {
    const res = await fetch(`${BASE_URL}/api/v1/vulnerability/scan/${scanId}/result`);
    const data = await handleResponse<{ status: string; data: ScanResult }>(res);
    return data.data;
  },

  async listScans(): Promise<any[]> {
    const res = await fetch(`${BASE_URL}/api/v1/vulnerability/scans`, { cache: "no-store" });
    const data = await handleResponse<{ status: string; data: any[] }>(res);
    return data.data;
  },

  // ─── Remediation ───────────────────────────────────────────────────────────
  async getRemediationPlan(scanId: string): Promise<RemediationGuidance[]> {
    const res = await fetch(`${BASE_URL}/api/v1/remediation/scan/${scanId}`);
    const data = await handleResponse<{ status: string; data: RemediationGuidance[] }>(res);
    return data.data;
  },

  async generatePatch(
    manifestContent: string,
    filename: string,
    scanId?: string
  ): Promise<PatchResult> {
    const res = await fetch(`${BASE_URL}/api/v1/remediation/patch`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        manifest_content: manifestContent,
        filename: filename,
        scan_id: scanId,
      }),
    });
    const data = await handleResponse<{ status: string; data: PatchResult }>(res);
    return data.data;
  },

  async generateManifestPatch(
    scanId: string,
    filename: string,
    manifestContent: string
  ): Promise<PatchResult> {
    const res = await fetch(`${BASE_URL}/api/v1/remediation/patch`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        manifest_content: manifestContent,
        filename: filename,
        scan_id: scanId,
      }),
    });
    const data = await handleResponse<{ status: string; data: PatchResult }>(res);
    return data.data;
  },

  async getCloudSummary(params?: {
    maxCritical?: number;
    maxHigh?: number;
    maxDeploymentRisk?: number;
  }): Promise<CloudSecuritySummary> {
    const qs = new URLSearchParams();
    if (params?.maxCritical !== undefined) qs.set("max_critical", String(params.maxCritical));
    if (params?.maxHigh !== undefined) qs.set("max_high", String(params.maxHigh));
    if (params?.maxDeploymentRisk !== undefined) {
      qs.set("max_deployment_risk", String(params.maxDeploymentRisk));
    }
    const suffix = qs.toString() ? `?${qs.toString()}` : "";
    const res = await fetch(`${BASE_URL}/api/v1/cloud/summary${suffix}`, { cache: "no-store" });
    const data = await handleResponse<{ status: string; data: CloudSecuritySummary }>(res);
    return data.data;
  },

  async scanContainerImage(payload: {
    imageRef?: string;
    archiveFile?: File | null;
    includeSyft?: boolean;
    offline?: boolean;
  }): Promise<CloudScan> {
    const form = new FormData();
    if (payload.imageRef) form.append("image_ref", payload.imageRef);
    if (payload.archiveFile) form.append("archive_file", payload.archiveFile);
    form.append("include_syft", String(Boolean(payload.includeSyft)));
    form.append("offline", String(payload.offline ?? true));
    const res = await fetch(`${BASE_URL}/api/v1/cloud/scan/container`, {
      method: "POST",
      body: form,
    });
    const data = await handleResponse<{ status: string; data: CloudScan }>(res);
    return data.data;
  },

  async scanIaCManifests(payload: {
    targetName: string;
    framework?: string;
    manifestContent?: string;
    filename?: string;
    files?: File[];
  }): Promise<CloudScan> {
    const form = new FormData();
    form.append("target_name", payload.targetName || "iac-bundle");
    if (payload.framework && payload.framework !== "auto") {
      form.append("framework", payload.framework);
    }
    if (payload.files && payload.files.length > 0) {
      payload.files.forEach((f) => form.append("files", f));
    } else if (payload.manifestContent) {
      form.append("manifest_content", payload.manifestContent);
      form.append("filename", payload.filename || "main.tf");
    }
    const res = await fetch(`${BASE_URL}/api/v1/cloud/scan/iac`, {
      method: "POST",
      body: form,
    });
    const data = await handleResponse<{ status: string; data: CloudScan }>(res);
    return data.data;
  },

  async evaluateCloudGate(payload: {
    appScanId?: string;
    containerScanId?: string;
    iacScanId?: string;
    maxCritical: number;
    maxHigh: number;
    maxDeploymentRisk: number;
  }): Promise<CloudGateResult> {
    const res = await fetch(`${BASE_URL}/api/v1/cloud/gate/evaluate`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        app_scan_id: payload.appScanId ?? null,
        container_scan_id: payload.containerScanId ?? null,
        iac_scan_id: payload.iacScanId ?? null,
        max_critical: payload.maxCritical,
        max_high: payload.maxHigh,
        max_deployment_risk: payload.maxDeploymentRisk,
      }),
    });
    const data = await handleResponse<{ status: string; data: CloudGateResult }>(res);
    return data.data;
  },

  async listCloudScans(): Promise<CloudScan[]> {
    const res = await fetch(`${BASE_URL}/api/v1/cloud/scans`, { cache: "no-store" });
    const data = await handleResponse<{ status: string; data: CloudScan[] }>(res);
    return data.data;
  },

  async deleteCloudScan(scanId: string): Promise<void> {
    const res = await fetch(`${BASE_URL}/api/v1/cloud/scans/${encodeURIComponent(scanId)}`, {
      method: "DELETE",
    });
    await handleResponse<{ status: string }>(res);
  },

  async clearAllCloudScans(): Promise<void> {
    const res = await fetch(`${BASE_URL}/api/v1/cloud/scans`, {
      method: "DELETE",
    });
    await handleResponse<{ status: string }>(res);
  },

  async scanCloudConfig(payload: {
    targetName: string;
    configContent?: string;
    file?: File | null;
  }): Promise<CloudScan> {
    const form = new FormData();
    form.append("target_name", payload.targetName || "cloud-config.json");
    if (payload.file) {
      form.append("file", payload.file);
    } else if (payload.configContent) {
      form.append("config_content", payload.configContent);
    }
    const res = await fetch(`${BASE_URL}/api/v1/cloud/scan/config`, {
      method: "POST",
      body: form,
    });
    const data = await handleResponse<{ status: string; data: CloudScan }>(res);
    return data.data;
  },

  async hardenIaCManifest(manifestContent: string, filename: string): Promise<IaCHardenResult> {
    const res = await fetch(`${BASE_URL}/api/v1/cloud/iac/harden`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        manifest_content: manifestContent,
        filename,
      }),
    });
    const data = await handleResponse<{ status: string; data: IaCHardenResult }>(res);
    return data.data;
  },

  async scanRepositorySBOM(sbomId: string, offline: boolean = true): Promise<CloudScan> {
    const res = await fetch(
      `${BASE_URL}/api/v1/cloud/scan/sbom/${encodeURIComponent(sbomId)}?offline=${String(offline)}`,
      { method: "POST" }
    );
    const data = await handleResponse<{ status: string; data: CloudScan }>(res);
    return data.data;
  },
};
