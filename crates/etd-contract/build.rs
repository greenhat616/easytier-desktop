fn main() -> Result<(), Box<dyn std::error::Error>> {
    let protos = ["proto/etd/v1/options.proto", "proto/etd/v1/host.proto"];
    for proto in protos {
        println!("cargo:rerun-if-changed={proto}");
    }
    let descriptor =
        std::path::PathBuf::from(std::env::var("OUT_DIR")?).join("host_descriptor.bin");
    prost_build::Config::new()
        .skip_debug([
            ".etd.v1.NetworkSpec",
            ".etd.v1.OwnKeys",
            ".etd.v1.CredentialJoin",
            ".etd.v1.ManagedCredential",
            ".etd.v1.AclDeclaration",
            ".etd.v1.ClaimPortalClientResponse",
            ".etd.v1.ImportTomlRequest",
            ".etd.v1.ExportTomlResponse",
            ".etd.v1.TomlPatch",
        ])
        .file_descriptor_set_path(descriptor)
        .compile_protos(&protos, &["proto"])?;
    Ok(())
}
