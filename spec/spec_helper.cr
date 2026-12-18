require "spec"
require "webmock"
require "../src/jwt"
require "../src/jwt/jwks"

# Compiles a snippet that has a `token` in scope and returns the compiler's
# error output, failing if the snippet compiles.
def compile_error(code : String) : String
  source = <<-CRYSTAL
    require "./src/jwt"
    token = JWT.encode({sub: "test"}, "key", JWT::Algorithm::HS256)
    #{code}
    CRYSTAL

  output = IO::Memory.new
  crystal = ENV["CRYSTAL"]? || "crystal"
  status = Process.run(crystal, ["eval", "--no-color"], input: IO::Memory.new(source), output: output, error: output, chdir: File.expand_path("..", __DIR__))
  fail "Expected a compile error but this compiled:\n#{code}" if status.success?
  output.to_s
end
