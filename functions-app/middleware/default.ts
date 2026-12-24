/** Runs before every function. It only logs. Change it, or add more files in middleware/ (sub folders are fine). */
export default {
  async before(_input, ctx, next) {
    ctx.log.info('middleware', { functionId: ctx.functionId });
    return next();
  },
} satisfies FnMiddleware;
