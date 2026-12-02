// Stable CLI import surface; every lifecycle operation shares one transaction implementation.
export { installCursor, upgradeCursor, repairCursor, uninstallCursor, recoverCursor } from "./lifecycle-operations.mjs";
