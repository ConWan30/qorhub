(function () {
  const root = document.documentElement;
  root.classList.add("js");
  const reduce = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const Motion = window.Motion;
  const nav = document.querySelector("[data-nav]");
  const toggle = document.querySelector("[data-nav-toggle]");
  const sheet = document.querySelector("[data-nav-sheet]");

  const onScroll = () => {
    if (nav) nav.classList.toggle("is-scrolled", window.scrollY > 8);
  };
  onScroll();
  window.addEventListener("scroll", onScroll, { passive: true });

  if (toggle && nav && sheet) {
    toggle.addEventListener("click", () => {
      const open = nav.classList.toggle("is-open");
      toggle.setAttribute("aria-expanded", String(open));
      sheet.hidden = !open;
    });
    sheet.querySelectorAll("a").forEach((link) => {
      link.addEventListener("click", () => {
        nav.classList.remove("is-open");
        toggle.setAttribute("aria-expanded", "false");
        sheet.hidden = true;
      });
    });
  }

  const reveals = Array.from(document.querySelectorAll(".reveal"));
  const show = (el) => el.classList.add("is-in");

  if (reduce || !Motion) {
    reveals.forEach(show);
    root.classList.add("qor-motion");
    return;
  }

  const { animate, inView, stagger, hover } = Motion;

  animate(
    ".hero-copy > *",
    { opacity: [0, 1], y: [18, 0] },
    { delay: stagger(0.07), duration: 0.62, ease: [0.22, 1, 0.36, 1] }
  );
  animate(
    ".hero-card",
    { opacity: [0, 1], y: [22, 0], scale: [0.98, 1] },
    { duration: 0.7, delay: 0.18, ease: [0.22, 1, 0.36, 1] }
  );

  inView(
    ".reveal",
    (el) => {
      animate(el, { opacity: [0, 1], y: [16, 0] }, { duration: 0.55, ease: [0.22, 1, 0.36, 1] });
      show(el);
    },
    { margin: "0px 0px -12% 0px", amount: 0.2 }
  );

  inView(".feature-card", (el) => {
    const cards = Array.from(document.querySelectorAll(".feature-card"));
    animate(
      cards,
      { opacity: [0, 1], y: [18, 0] },
      { delay: stagger(0.07), duration: 0.5, ease: [0.22, 1, 0.36, 1] }
    );
    cards.forEach(show);
  }, { amount: 0.15 });

  const beam = document.querySelector(".flow__beam");
  const steps = document.querySelectorAll(".flow__step");
  if (beam) {
    inView(".flow", () => {
      animate(beam, { scaleX: [0, 1] }, { duration: 1.1, ease: [0.22, 1, 0.36, 1] });
      animate(steps, { opacity: [0.35, 1], y: [10, 0] }, { delay: stagger(0.12), duration: 0.45 });
    }, { amount: 0.4 });
  }

  hover(".card, .flow__step, .btn, .nav__cta", (el) => {
    animate(el, { y: -2 }, { duration: 0.18 });
    return () => animate(el, { y: 0 }, { duration: 0.2 });
  });

  root.classList.add("qor-motion");
  window.setTimeout(() => {
    reveals.forEach((el) => {
      if (!el.classList.contains("is-in")) show(el);
    });
  }, 2800);
})();
