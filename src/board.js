// Draws the parts of the window that depend on its size: the pattern on the
// card, the lines from the chip, and the path down through the steps.
const byId = id => document.getElementById(id);

// Fine overlapping petals, like the security print on an ID card or a banknote.
export function drawPattern() {
  let d = "";
  for (let line = 0; line < 40; line++) {
    for (let i = 0; i <= 270; i++) {
      const angle = i * Math.PI / 135;
      const r = 260 + (54 + line * 6.3) * Math.sin(9 * angle + line * .16);
      d += (i ? "L" : "M") + (r * Math.cos(angle)).toFixed(1) + " " + (r * Math.sin(angle)).toFixed(1);
    }
  }
  byId("rosette").setAttribute("d", d);
}

// One line runs from each contact and joins the path. A gap means a problem.
function drawTraces(reader, chip, x) {
  const narrow = reader.width < 600;
  const pitch = narrow ? 8 : 10;
  const bend = 12;
  const floor = byId("card").offsetHeight + (narrow ? 13 : 16);
  const pads = [...byId("checks").children];
  const inserted = byId("app").dataset.card === "in";
  [...byId("traces").children].forEach((trace, i) => {
    const state = pads[i]?.dataset.state ?? "none";
    trace.setAttribute("class", state + (inserted ? " live" : ""));
    // Each line leaves below its own contact: 1 and 3 on the left, 2 and 4 on the right.
    const slot = [0, 2, 1, 3][i];
    const from = chip.left - reader.left + chip.width / 2 + (slot - 1.5) * 26;
    const y = floor + slot * pitch;
    const start = "M" + from + " " + (chip.bottom - reader.top) + "V" + (y - bend) + "l" + -bend + " " + bend;
    const end = "H" + (x + bend) + "l" + -bend + " " + bend + "V" + reader.height;
    const gap = from - bend - 40 - slot * 6;
    const broken = inserted && ["warn", "fail"].includes(state);
    trace.children[0].setAttribute("d", broken ? start + "H" + gap : start + end);
    trace.children[1].setAttribute("d", start + end);
  });
}

// The path ends at the last step on the page and is gold up to the current one.
function drawRail(app, reader, live) {
  const nodes = [...document.querySelectorAll(".node")].filter(node => node.offsetParent);
  const at = node => node.getBoundingClientRect().top - reader.bottom + 15;
  const current = nodes.at(-1)?.matches(".done") ? -1 : nodes.findIndex(node => !node.matches(".done") && !node.querySelector(":scope > input:checked"));
  const rail = byId("rail");
  rail.style.height = 0;
  if (!nodes.length) return;
  const height = at(nodes.at(-1));
  // While there is a problem, the gold stops at the fix steps.
  const fix = nodes.filter((node, i) => !node.closest("#sign-in") && (current < 0 || i <= current)).at(-1);
  const lit = current < 0 ? height : live ? at(nodes[current]) : current && fix ? at(fix) : 0;
  // Sign-in isn’t the next thing to do while there is a problem, or after it failed.
  const signIn = live && !nodes.at(-1).matches(".failed");
  nodes.forEach((node, i) => node.classList.toggle("current", i === current && (signIn || !node.closest("#sign-in"))));
  rail.style.top = reader.bottom - app.top + "px";
  rail.style.height = height + "px";
  rail.firstChild.style.transform = "scaleY(" + lit / height + ")";
}

export function drawBoard(live) {
  const app = byId("app").getBoundingClientRect();
  const reader = byId("reader").getBoundingClientRect();
  const chip = byId("chip").getBoundingClientRect();
  const card = byId("card");
  byId("print").style.transform = "translate(" + (chip.left - reader.left - card.offsetLeft + chip.width / 2) + "px, " + (chip.top - reader.top + chip.height / 2) + "px)";
  drawTraces(reader, chip, byId("rail").offsetLeft + byId("rail").offsetWidth / 2);
  drawRail(app, reader, live);
  light();
}

// One light falls across the whole chip and follows the pointer.
export function light(event) {
  const chip = byId("chip").getBoundingClientRect();
  const x = event?.clientX ?? chip.left + chip.width * .3;
  const y = event?.clientY ?? chip.top;
  for (const part of byId("chip").querySelectorAll("button")) {
    const box = part.getBoundingClientRect();
    part.style.setProperty("--x", x - box.left + "px");
    part.style.setProperty("--y", y - box.top + "px");
  }
}
