/** onStart runs once before the app is ready; onStop runs on shutdown after the last request. They only log. */
export default {
  async onStart(ctx) {
    ctx.log.info('init: start');
  },
  async onStop(ctx) {
    ctx.log.info('init: stop');
  },
} satisfies InitHooks;
