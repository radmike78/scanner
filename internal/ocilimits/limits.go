// Package ocilimits defines a common, administrator-pinned ceiling for the
// transfer and inventory stages. No request can supply or change it.
package ocilimits

type Policy struct {
	ArchiveMiB  int `json:"archive_mib,omitempty"`
	ExpandedMiB int `json:"expanded_mib,omitempty"`
	Layers      int `json:"layers,omitempty"`
}

func (p Policy) Valid() bool {
	return p.ArchiveMiB >= 0 && p.ArchiveMiB <= 192 && p.ExpandedMiB >= 0 && p.ExpandedMiB <= 384 && p.Layers >= 0 && p.Layers <= 64
}
func (p Policy) Archive() int64 {
	if p.ArchiveMiB == 0 {
		return 64 << 20
	}
	return int64(p.ArchiveMiB) << 20
}
func (p Policy) Expanded() int64 {
	if p.ExpandedMiB == 0 {
		return 64 << 20
	}
	return int64(p.ExpandedMiB) << 20
}
func (p Policy) Count() int {
	if p.Layers == 0 {
		return 16
	}
	return p.Layers
}

const (
	DockerManifest = "application/vnd.docker.distribution.manifest.v2+json"
	DockerConfig   = "application/vnd.docker.container.image.v1+json"
	DockerLayer    = "application/vnd.docker.image.rootfs.diff.tar.gzip"
	OCI            = "application/vnd.oci.image."
)

func Config(manifest string) string {
	switch manifest {
	case DockerManifest:
		return DockerConfig
	case OCI + "manifest.v1+json":
		return OCI + "config.v1+json"
	}
	return ""
}
func Layer(manifest, layer string) bool {
	return manifest == DockerManifest && layer == DockerLayer || manifest == OCI+"manifest.v1+json" && (layer == OCI+"layer.v1.tar" || layer == OCI+"layer.v1.tar+gzip")
}
