import rubico from "@grucloud/eslint-plugin-rubico";

export default [
  ...rubico.configs.recommended,
  // The tests may block: they generate keys and run openssl synchronously
  { files: ["test/**"], rules: { "rubico/no-sync": "off" } },
];
