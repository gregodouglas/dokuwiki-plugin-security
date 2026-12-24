// ESLint: catches bugs in the plugin's JavaScript. Formatting is Prettier's job.
import js from "@eslint/js";
import globals from "globals";

export default [
    { ignores: ["node_modules/"] },
    js.configs.recommended,
    {
        files: ["script.js"],
        languageOptions: {
            ecmaVersion: "latest",
            // DokuWiki's js.php concatenates every script.js into one classic script
            sourceType: "script",
            globals: {
                ...globals.browser,
                // provided by DokuWiki's own JavaScript
                jQuery: "readonly",
                JSINFO: "readonly",
                LANG: "readonly",
                DOKU_BASE: "readonly",
            },
        },
    },
    {
        files: ["_jstest/**/*.js", "*.config.mjs"],
        languageOptions: { ecmaVersion: "latest", sourceType: "module", globals: globals.node },
    },
];
