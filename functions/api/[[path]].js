import { handle } from '../../src/api.js';

// Every request to /api/* is handled by src/api.js
export const onRequest = (context) => handle(context.request, context.env);
