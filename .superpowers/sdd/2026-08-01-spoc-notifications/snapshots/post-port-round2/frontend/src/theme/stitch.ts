/**
 * Design tokens for the whole UI.
 *
 * This module is now a re-export. The values live in ./uvm.ts (the dark "UVM console"
 * world, reference renders in /designs/uvm/*.html). The previous light "Precision
 * Enterprise Console" tokens are preserved verbatim in ./precisionConsole.ts — nothing
 * imports that file, it exists so the old look can be restored by pointing this
 * re-export at it instead.
 *
 * Why a re-export rather than renaming the imports across the app: a dozen modules
 * already do `import { COLOR, SPACE } from "../theme/stitch"`. Keeping the path and the
 * export names stable is what let the palette change without touching those files, and
 * it keeps the swap reversible in one line.
 */

export * from "./uvm";
