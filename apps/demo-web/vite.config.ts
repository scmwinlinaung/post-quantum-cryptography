import { defineConfig } from 'vite';

// Relative base so the built site works at any deploy root: GitHub Pages
// project pages (/repo/), a custom domain, or a plain static host.
export default defineConfig({ base: './' });
