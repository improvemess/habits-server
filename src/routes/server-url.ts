import { type Request } from 'express';

/**
 * The habits-server base URL as it appears in signed messages and friends
 * links (normalized, base path included, no trailing slash).
 */
export type ServerUrl = (req: Request) => string;
