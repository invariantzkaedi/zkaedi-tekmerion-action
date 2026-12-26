/**
 * ZEP-01: Safe deterministic artifact & collection hashing.
 * Rejects path traversal, empty inputs, and symlinks escaping the artifact root.
 */

import fs from "node:fs";
import path from "node:path";
import { sha256Bytes, sha256File } from "./crypto.mjs";
import { canonicalizeJcs } from "./jcs.mjs";

export function normalizeSafeRelPath(relPath) {
  if (typeof relPath !== "string" || relPath.length === 0) {
    throw new Error("ARTIFACT_PATH_EMPTY");
  }
  const posix = relPath.split("\\").join("/");
  if (posix.startsWith("/") || /^[A-Za-z]:/.test(posix) || posix.includes("\0")) {
    throw new Error(`UNSAFE_ABSOLUTE_PATH:${relPath}`);
  }
  const parts = posix.split("/");
  if (parts.some((p) => p === "" || p === "." || p === "..")) {
    throw new Error(`UNSAFE_PATH_SEGMENT:${relPath}`);
  }
  return parts.join("/");
}

function walkDirectory(rootReal, currentDir, items) {
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
  for (const entry of entries) {
    const fullPath = path.join(currentDir, entry.name);
    const lstat = fs.lstatSync(fullPath);
    if (lstat.isSymbolicLink()) {
      const targetReal = fs.realpathSync(fullPath);
      const relCheck = path.relative(rootReal, targetReal);
      if (relCheck.startsWith("..") || path.isAbsolute(relCheck)) {
        throw new Error(`SYMLINK_ESCAPE:${fullPath}`);
      }
      const tstat = fs.statSync(targetReal);
      if (tstat.isDirectory()) {
        walkDirectory(rootReal, targetReal, items);
      } else if (tstat.isFile()) {
        const rel = normalizeSafeRelPath(path.relative(rootReal, fullPath));
        items.push({
          path: rel,
          size_bytes: tstat.size,
          sha256: sha256File(targetReal),
          blake3: null,
        });
      }
      continue;
    }
    if (lstat.isDirectory()) {
      walkDirectory(rootReal, fullPath, items);
    } else if (lstat.isFile()) {
      const rel = normalizeSafeRelPath(path.relative(rootReal, fullPath));
      items.push({
        path: rel,
        size_bytes: lstat.size,
        sha256: sha256File(fullPath),
        blake3: null,
      });
    }
  }
}

export function collectArtifacts(targetPath) {
  if (typeof targetPath !== "string" || targetPath.trim().length === 0) {
    throw new Error("ARTIFACT_TARGET_MISSING");
  }
  const resolved = path.resolve(targetPath);
  if (!fs.existsSync(resolved)) {
    throw new Error(`ARTIFACT_NOT_FOUND:${resolved}`);
  }
  const lstat = fs.lstatSync(resolved);
  const items = [];
  let kind;
  if (lstat.isFile()) {
    kind = resolved.endsWith(".zip") || resolved.endsWith(".tar.gz") ? "archive" : "file";
    items.push({
      path: path.basename(resolved),
      size_bytes: lstat.size,
      sha256: sha256File(resolved),
      blake3: null,
    });
  } else if (lstat.isDirectory()) {
    kind = "directory";
    const realRoot = fs.realpathSync(resolved);
    walkDirectory(realRoot, realRoot, items);
    items.sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  } else {
    throw new Error(`UNSUPPORTED_ARTIFACT_TYPE:${resolved}`);
  }
  if (items.length === 0) {
    throw new Error(`EMPTY_ARTIFACT_COLLECTION:${resolved}`);
  }
  const collectionSha256 = sha256Bytes(Buffer.from(canonicalizeJcs(items), "utf8"));
  return {
    rootPath: resolved,
    kind,
    items,
    collectionSha256,
  };
}
