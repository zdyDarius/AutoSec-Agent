import { fileURLToPath, URL } from 'node:url';
import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';
export default defineConfig({
    plugins: [vue()],
    resolve: {
        alias: {
            '@': fileURLToPath(new URL('./src', import.meta.url)),
        },
    },
    server: {
        port: 5173,
        proxy: {
            '/api': {
                target: 'http://127.0.0.1:8000',
                changeOrigin: true,
            },
        },
    },
    worker: {
        format: 'es',
    },
    build: {
        chunkSizeWarningLimit: 6000,
        rollupOptions: {
            output: {
                manualChunks: {
                    monaco: ['monaco-editor'],
                    echarts: ['echarts'],
                    element: ['element-plus'],
                    vueflow: ['@vue-flow/core'],
                },
            },
        },
    },
});
