// app.js -- JavaScript fixture
export function renderFrame(ctx) { return ctx.draw(); }
const computeScore = (a, b) => a + b;
class Player {
  constructor(name) { this.name = name; }
  move(dx, dy) { this.x += dx; this.y += dy; }
}
module.exports = { renderFrame, computeScore, Player };
