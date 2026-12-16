export function isValidName(value) {
  return typeof value === "string" && value.trim().length > 0;
}
