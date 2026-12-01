// Per-file outcome of opening a file and decoding the first frame of every
// sequence track (D4, regression check for M2b). Prints one line per file:
//   <name>\t<read:ok|err>\t<tracks>\t<frames decoded>
#include <libheif/heif.h>
#include <libheif/heif_sequences.h>
#include <cstdio>
#include <vector>
#include <string>
int main(int argc, char** argv) {
  for (int i = 1; i < argc; i++) {
    std::string name = argv[i];
    name = name.substr(name.find_last_of('/') + 1);
    heif_context* ctx = heif_context_alloc();
    if (heif_context_read_from_file(ctx, argv[i], nullptr).code) {
      printf("%s\terr\t0\t0\n", name.c_str()); heif_context_free(ctx); continue;
    }
    int n = heif_context_number_of_sequence_tracks(ctx), frames = 0;
    if (n > 0 && n < 16) {
      std::vector<uint32_t> ids(n);
      heif_context_get_track_ids(ctx, ids.data());
      for (uint32_t id : ids) {
        heif_track* t = heif_context_get_track(ctx, id);
        if (!t) continue;
        heif_image* img = nullptr;
        if (heif_track_decode_next_image(t, &img, heif_colorspace_undefined, heif_chroma_undefined, nullptr).code == heif_error_Ok) {
          frames++; heif_image_release(img);
        }
        heif_track_release(t);
      }
    }
    printf("%s\tok\t%d\t%d\n", name.c_str(), n, frames);
    heif_context_free(ctx);
  }
}
