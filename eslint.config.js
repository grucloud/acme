import riocuru from "eslint-plugin-riocuru";

export default [
  ...riocuru.configs.recommended,
  // The tests may block: they generate keys and run openssl synchronously
  { files: ["test/**"], rules: { "riocuru/no-sync": "off" } },
];
