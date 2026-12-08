// The order each burglar works in: four steps, drawn as a small line. Same steps, different order.
const HABITS = [[0, 1, 2, 3], [0, 2, 1, 3], [1, 0, 3, 2], [2, 0, 1, 3], [3, 1, 0, 2]] as const;
const WANTED = 3;

/** Five houses, the same footprints at each, a different way of working above each; one is singled out. */
export function Story() {
  return (
    <svg className="story" viewBox="0 0 560 250" role="img"
      aria-label="Five houses in a row. The footprints left at each are almost the same. Above each house a line shows the order the burglar worked in, and each line is different. One house is circled: the burglar is told apart by how they act, not by the traces.">
      <text className="story-label" x="0" y="34">How they act</text>
      <text className="story-label" x="0" y="222">What they leave</text>
      <line className="story-ground" x1="96" y1="176" x2="556" y2="176" />
      {HABITS.map((habit, i) => {
        const x = 140 + i * 96;
        const points = habit.map((h, k) => `${x - 27 + k * 18},${46 - h * 9}`).join(" ");
        return (
          <g key={i} className={i === WANTED ? "story-house wanted" : "story-house"}>
            <polyline className="story-habit" points={points} />
            {habit.map((h, k) => <circle key={k} className="story-step" cx={x - 27 + k * 18} cy={46 - h * 9} r="3.5" />)}
            <path className="story-home" d={`M${x - 26} 176V128L${x} 104L${x + 26} 128V176Z`} />
            <rect className="story-door" x={x - 6} y="150" width="12" height="26" rx="1" />
            {[0, 1, 2].map((k) => (
              <g key={k} className="story-print">
                <ellipse cx={x - 16 + k * 14} cy={k % 2 ? 216 : 208} rx="4" ry="6.5" transform={`rotate(${k % 2 ? 12 : -12} ${x - 16 + k * 14} ${k % 2 ? 216 : 208})`} />
              </g>
            ))}
            {i === WANTED && <ellipse className="story-ring" cx={x} cy="96" rx="52" ry="92" pathLength="1" />}
          </g>
        );
      })}
    </svg>
  );
}
