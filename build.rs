fn main() {
    let file_descriptors = protox::compile(["src/proto/header.proto"], ["src/proto/"]).unwrap();
    prost_build::compile_fds(file_descriptors).unwrap();
}
