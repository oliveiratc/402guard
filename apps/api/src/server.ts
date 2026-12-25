import { createApp } from './app.js';
import { loadConfig } from './config.js';

const config = loadConfig(process.env);
const app = createApp({ config });

app.listen(config.port, () => {
  process.stdout.write(
    `${JSON.stringify({
      timestamp: new Date().toISOString(),
      event: 'server_started',
      port: config.port,
      mode: config.mode,
      network: config.network,
      version: config.version,
    })}\n`,
  );
});

export { app };
