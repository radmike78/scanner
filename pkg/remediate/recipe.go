package remediate

// Recipe describes a review path, independent of availability of an approved
// version or authority to edit a source file. File names are examples until
// the workload reviewer binds a particular input.
type Recipe struct {
	Definition string `json:"definition"`
	Change     string `json:"change"`
	Impact     string `json:"impact"`
	Test       string `json:"test"`
}

// A transitive dependency is owned by its parent or resolver. Never prescribe
// adding an unrelated direct pin to make the inventory look different.
func RecipeFor(eco string, transitive bool) Recipe {
	var r Recipe
	switch eco {
	case "deb", "rpm", "apk":
		r = Recipe{"Containerfile or Dockerfile and the base image digest", "Prefer the distribution security build in the supported stream. If inherited, refresh the approved base digest or its package pin and rebuild the image.", "The solver may change shared libraries and dependent packages. Compare the complete transaction before accepting it.", "Verify signatures, binary and source package versions, the vendor advisory and loaded library versions after restart."}
	case "pypi", "python", "pip":
		r = Recipe{"requirements.in, requirements.txt, pyproject.toml or the owning Python lock", "Change the exact requirement in the owning project. Resolve all direct inputs together. Regenerate the hash lock with approved wheels and compare every transitive dependency. Rebuild the image from a clean environment.", "The Python version, native wheel platform or constraints of another dependency can block the change.", "Run pip check, import the changed library and repeat the application operation that consumes it."}
	case "maven", "java":
		r = Recipe{"pom.xml, build.gradle or the dependency management file", "Change the dependency or the release platform that manages its version. Resolve constraints, regenerate locks and rebuild the packaged application.", "Managed versions and shaded copies may keep old code in the runtime archive.", "Compare the resolved dependency tree with libraries inside the final JAR or WAR. Exercise dependent methods."}
	case "npm", "node":
		r = Recipe{"package.json and the matching package manager lock", "Update the owning dependency. Regenerate the lock with the approved package manager and rebuild from the locked tree.", "Peer dependency constraints or a different Node.js runtime can break installation or behavior.", "Compare the installed dependency graph, check peer conflicts and test the built application on the target runtime."}
	case "golang", "go":
		r = Recipe{"go.mod, go.sum and any vendor directory", "Update the module requirement. Reconcile module checksums, replacements and vendored code. Recompile the binary and rebuild its image.", "Module selection may raise other module versions or require a newer toolchain.", "Verify the module graph and the version recorded in the rebuilt executable. Test all importing packages."}
	case "cargo", "rust":
		r = Recipe{"Cargo.toml and Cargo.lock", "Update the crate requirement and regenerate the lock. Rebuild the binary with the approved feature set.", "Optional features and native library bindings can change the runtime behavior.", "Compare the locked dependency tree for each target and exercise enabled features."}
	case "nuget", "dotnet":
		r = Recipe{"Project file or Directory.Packages.props and packages.lock.json", "Update the managed package version, restore dependencies and rebuild each target framework.", "Framework constraints may select different assemblies at runtime.", "Compare restored and deployed assemblies and run integration tests per target framework."}
	case "gem", "rubygems":
		r = Recipe{"Gemfile and Gemfile.lock", "Update the gem constraint and regenerate the lock for each supported platform. Rebuild native extensions.", "Ruby version and native extension requirements may differ.", "Check the installed bundle and exercise the consuming application route."}
	default:
		r = Recipe{"Build definition or package inventory for the exact artifact", "Preserve the current application release where a supported security repair exists. If inherited, compare a corrected base image with an update to the owning dependency.", "The owning package or build definition is unresolved. A broad upgrade could change unrelated dependencies.", "Compare the original inventory and build inputs to the rebuilt artifact and exercise its affected business operation."}
	}
	if transitive {
		r.Change = "Update the parent dependency or its supported constraint first. Regenerate the resolved dependency graph and rebuild the artifact. Avoid adding a direct dependency just to override the reported version."
	}
	return r
}
