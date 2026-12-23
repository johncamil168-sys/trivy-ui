import http from 'node:http';
import { getLatestScanByImageMap, formatScanMeta } from './db.js';

const DOCKER_SOCKET = process.env.DOCKER_SOCKET || '/var/run/docker.sock';

function dockerGet(path) {
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        socketPath: DOCKER_SOCKET,
        path,
        method: 'GET',
        timeout: 8000,
      },
      (res) => {
        let body = '';
        res.setEncoding('utf8');
        res.on('data', (chunk) => {
          body += chunk;
        });
        res.on('end', () => {
          if (res.statusCode >= 200 && res.statusCode < 300) {
            try {
              resolve(JSON.parse(body));
            } catch (err) {
              reject(new Error(`Invalid JSON from Docker API: ${err.message}`));
            }
          } else {
            reject(
              new Error(
                `Docker API ${path} returned ${res.statusCode}: ${body.slice(0, 200)}`
              )
            );
          }
        });
      }
    );

    req.on('timeout', () => {
      req.destroy(new Error('Docker API request timed out'));
    });

    req.on('error', (err) => {
      reject(err);
    });

    req.end();
  });
}

export async function pingDocker() {
  try {
    const version = await dockerGet('/version');
    return {
      connected: true,
      version: version.Version || 'unknown',
      apiVersion: version.ApiVersion || '',
      os: version.Os || 'linux',
      arch: version.Arch || '',
    };
  } catch (err) {
    return {
      connected: false,
      error: err.message,
    };
  }
}

export async function inspectLocalImage(imageRef) {
  try {
    return await dockerGet(`/images/${encodeURIComponent(imageRef)}/json`);
  } catch {
    return null;
  }
}

export async function listLocalImages(query = '') {
  const rawImages = await dockerGet('/images/json');
  const latestScans = getLatestScanByImageMap();
  const normalizedQuery = query.trim().toLowerCase();

  const entries = [];
  const seenRefs = new Set();

  for (const img of rawImages) {
    const fullId = img.Id || '';
    const shortId = fullId.replace(/^sha256:/, '').slice(0, 12);
    const createdIso = img.Created
      ? new Date(img.Created * 1000).toISOString()
      : null;
    const repoTags =
      Array.isArray(img.RepoTags) && img.RepoTags.length > 0
        ? img.RepoTags
        : [];
    const validTags = repoTags.filter((t) => t && t !== '<none>:<none>');

    if (validTags.length > 0) {
      for (const fullTag of validTags) {
        if (seenRefs.has(fullTag)) continue;
        seenRefs.add(fullTag);
        const lastColon = fullTag.lastIndexOf(':');
        const repository =
          lastColon > -1 ? fullTag.slice(0, lastColon) : fullTag;
        const tag = lastColon > -1 ? fullTag.slice(lastColon + 1) : 'latest';
        const lastScanRow = latestScans.get(fullTag);

        entries.push({
          name: fullTag,
          repository,
          tag,
          id: fullId,
          shortId,
          size: img.Size || 0,
          createdAt: createdIso,
          dangling: false,
          repoDigests: img.RepoDigests || [],
          lastScan: lastScanRow ? formatScanMeta(lastScanRow) : null,
        });
      }
    } else if (shortId) {
      // Include dangling images only if explicitly searched or fallback
      const name = shortId;
      if (seenRefs.has(name)) continue;
      seenRefs.add(name);
      const lastScanRow = latestScans.get(name);
      entries.push({
        name,
        repository: '<none>',
        tag: shortId,
        id: fullId,
        shortId,
        size: img.Size || 0,
        createdAt: createdIso,
        dangling: true,
        repoDigests: img.RepoDigests || [],
        lastScan: lastScanRow ? formatScanMeta(lastScanRow) : null,
      });
    }
  }

  // Filter & rank suggestions for instant autocomplete UX
  const scored = [];
  for (const item of entries) {
    if (!normalizedQuery) {
      // Hide dangling images from default unfiltered suggestion dropdown unless no tagged images
      if (item.dangling && entries.some((e) => !e.dangling)) continue;
      scored.push({ item, rank: item.lastScan ? 2 : 1 });
      continue;
    }

    const nameLower = item.name.toLowerCase();
    const repoLower = item.repository.toLowerCase();
    const tagLower = item.tag.toLowerCase();
    const idLower = item.shortId.toLowerCase();

    let rank = 0;
    if (nameLower === normalizedQuery) rank = 100;
    else if (nameLower.startsWith(normalizedQuery)) rank = 80;
    else if (repoLower.startsWith(normalizedQuery)) rank = 70;
    else if (nameLower.includes(normalizedQuery)) rank = 50;
    else if (tagLower.includes(normalizedQuery)) rank = 40;
    else if (idLower.startsWith(normalizedQuery)) rank = 35;
    else {
      // Fuzzy token matching (e.g. "ng alp" matches "nginx:alpine")
      const tokens = normalizedQuery.split(/[\s:/-]+/).filter(Boolean);
      if (tokens.length > 0 && tokens.every((t) => nameLower.includes(t))) {
        rank = 25;
      }
    }

    if (rank > 0) {
      scored.push({ item, rank });
    }
  }

  scored.sort((a, b) => {
    if (b.rank !== a.rank) return b.rank - a.rank;
    const aTime = a.item.createdAt ? Date.parse(a.item.createdAt) : 0;
    const bTime = b.item.createdAt ? Date.parse(b.item.createdAt) : 0;
    return bTime - aTime;
  });

  return scored.map((s) => s.item);
}
