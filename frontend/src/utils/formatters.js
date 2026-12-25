export const CATEGORY_META = {
  benign: {
    label: 'Benign',
    className: 'badge-benign',
    description: 'No malicious lexical indicators detected by the classifier.',
  },
  defacement: {
    label: 'Defacement',
    className: 'badge-defacement',
    description: 'Patterns resemble compromised or defaced web pages.',
  },
  phishing: {
    label: 'Phishing',
    className: 'badge-phishing',
    description: 'Indicators align with credential-harvesting or deceptive URLs.',
  },
  malware: {
    label: 'Malware',
    className: 'badge-malware',
    description: 'URL structure resembles malware distribution or payload links.',
  },
};

export function getCategoryMeta(category) {
  const key = (category || '').toLowerCase();
  return (
    CATEGORY_META[key] || {
      label: category || 'Unknown',
      className: 'badge-neutral',
      description: 'Classification result.',
    }
  );
}

export function formatPercent(value) {
  if (value === null || value === undefined || Number.isNaN(Number(value))) {
    return 'N/A';
  }
  return `${(Number(value) * 100).toFixed(1)}%`;
}

export function formatTimestamp(isoString) {
  if (!isoString) return '—';
  const date = new Date(isoString);
  if (Number.isNaN(date.getTime())) return isoString;
  return date.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
  });
}

export function validateUrlInput(rawUrl) {
  const value = (rawUrl || '').trim();
  if (!value) {
    return 'Please enter a URL to analyze.';
  }
  if (value.length < 4) {
    return 'URL is too short to analyze.';
  }
  if (value.length > 2048) {
    return 'URL exceeds maximum length of 2048 characters.';
  }
  if (/\s/.test(value)) {
    return 'URL must not contain whitespace.';
  }
  const lower = value.toLowerCase();
  if (
    lower.startsWith('javascript:') ||
    lower.startsWith('data:') ||
    lower.startsWith('vbscript:')
  ) {
    return 'Unsupported or unsafe URL scheme.';
  }
  if (!value.includes('.') && !lower.startsWith('http://localhost') && !lower.startsWith('localhost')) {
    return 'Please enter a valid domain or URL (e.g. https://example.com).';
  }
  return null;
}

export const FEATURE_LABELS = {
  url_length: 'URL Length',
  domain_length: 'Domain Length',
  path_length: 'Path Length',
  num_dots: 'Dots',
  num_hyphens: 'Hyphens',
  num_underscores: 'Underscores',
  num_special_chars: 'Special Chars',
  num_subdomains: 'Subdomains',
  num_params: 'Query Params',
  num_digits: 'Digits',
  num_slashes: 'Slashes',
  is_https: 'HTTPS Scheme',
  has_ip_address: 'IP Address Host',
  suspicious_keywords_count: 'Suspicious Keywords',
  has_unusual_patterns: 'Unusual Patterns',
};
