// Stylelint: catches mistakes in the plugin's LESS. Formatting is Prettier's job.
// DokuWiki compiles style.less with lesserphp after replacing the template's
// __placeholders__ (colours etc.), which these rules can't judge.
export default {
    extends: ["stylelint-config-recommended"],
    customSyntax: "postcss-less",
    ignoreFiles: ["node_modules/**"],
    rules: {
        "declaration-property-value-no-unknown": null,
        "media-feature-name-value-no-unknown": null,
        "font-family-no-missing-generic-family-keyword": null,
    },
};
