import { ArchRigConfig, Layer, MergedConfig, ApprovalAction } from '../types.js';

export function mergeLayers(config: ArchRigConfig): MergedConfig {
  const errors: string[] = [...(config as MergedConfig)._mergeErrors || []];
  const merged: MergedConfig = { ...config };

  if (!config.layers) {
    if (errors.length > 0) {
      merged._mergeErrors = errors;
    }
    return merged;
  }

  // Start with org layer as base
  let currentTools = { ...config.tools };
  let currentPaths = { ...config.paths };
  let currentApprovals = { ...config.approvals };

  // Apply org layer (from registry or local)
  if (config.layers.org) {
    const result = applyLayer(currentTools, currentPaths, currentApprovals, config.layers.org, 'org');
    currentTools = result.tools;
    currentPaths = result.paths;
    currentApprovals = result.approvals;
    errors.push(...result.errors);
  }

  // Apply department layer (from registry team or local, must only tighten)
  if (config.layers.department) {
    const result = applyLayer(currentTools, currentPaths, currentApprovals, config.layers.department, 'department');
    currentTools = result.tools;
    currentPaths = result.paths;
    currentApprovals = result.approvals;
    errors.push(...result.errors);
  }

  // Apply agent layer (must only tighten)
  if (config.layers.agent) {
    const result = applyLayer(currentTools, currentPaths, currentApprovals, config.layers.agent, 'agent');
    currentTools = result.tools;
    currentPaths = result.paths;
    currentApprovals = result.approvals;
    errors.push(...result.errors);
  }

  merged.tools = currentTools;
  merged.paths = currentPaths;
  merged.approvals = currentApprovals;

  if (errors.length > 0) {
    merged._mergeErrors = errors;
  }

  return merged;
}

function applyLayer(
  tools: { allow?: string[]; deny?: string[] },
  paths: { forbidden?: string[] },
  approvals: { actions?: ApprovalAction[] },
  layer: Layer,
  layerName: string
): {
  tools: { allow?: string[]; deny?: string[] };
  paths: { forbidden?: string[] };
  approvals: { actions?: ApprovalAction[] };
  errors: string[];
} {
  const errors: string[] = [];

  // Tighten-only semantics: layers can add denies, forbidden paths, and approvals
  // but cannot add allows (which would loosen)

  if (layer.tools) {
    if (layer.tools.allow && layer.tools.allow.length > 0) {
      errors.push(`Layer ${layerName} attempted to add allowed tools, which would loosen policy`);
    }

    if (layer.tools.deny) {
      tools.deny = [...(tools.deny || []), ...layer.tools.deny];
    }
  }

  if (layer.paths?.forbidden) {
    paths.forbidden = [...(paths.forbidden || []), ...layer.paths.forbidden];
  }

  if (layer.approvals?.actions) {
    approvals.actions = [...(approvals.actions || []), ...layer.approvals.actions];
  }

  return { tools, paths, approvals, errors };
}

export function validateMergedConfig(merged: MergedConfig): void {
  if (merged._mergeErrors && merged._mergeErrors.length > 0) {
    throw new Error(`Policy merge failed:\n${merged._mergeErrors.join('\n')}`);
  }
}
