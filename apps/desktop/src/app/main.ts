import { mount } from 'svelte';
import '@fontsource-variable/inter';
import '@fontsource-variable/jetbrains-mono';
import '../shared/styles/app.css';
import App from './App.svelte';
import TrayMenuApp from './TrayMenuApp.svelte';

const target = document.getElementById('app');

if (!target) {
  throw new Error('Root element #app not found');
}

const isTrayPopup =
  typeof window !== 'undefined' &&
  new URLSearchParams(window.location.search).get('view') === 'tray';

const app = mount(isTrayPopup ? TrayMenuApp : App, {
  target,
});

export default app;
