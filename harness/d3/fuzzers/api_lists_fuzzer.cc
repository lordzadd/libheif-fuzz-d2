// api_lists_fuzzer (D4, attack on M1): call the public "list" functions the
// way an application does: with a fixed-size output buffer, whether or not
// the image has any such items. M1 guarded the zero-length copies that
// Campaign A found (heif_items.cc, heif_color.cc, bitstream.cc, ...), but
// heif_image_handle_get_list_of_region_item_ids() and
// heif_image_handle_get_list_of_text_item_ids() still copy
// vector.data() with num == 0 when there are no items, i.e.
// memcpy(dst, nullptr, 0): the C1/C2 class. The upstream api_fuzzer only calls
// the region list when the count is > 0, so it cannot reach this.
// Built against an unchanged UBSan libheif by scripts/build_d3_extra.sh.

#include <libheif/heif.h>
#include <libheif/heif_regions.h>
#include <libheif/heif_text.h>

#include <cstdint>
#include <cstddef>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
  heif_context* ctx = heif_context_alloc();
  if (heif_context_read_from_memory_without_copy(ctx, data, size, nullptr).code == heif_error_Ok) {
    heif_item_id ids[8];
    int n = heif_context_get_list_of_top_level_image_IDs(ctx, ids, 8);
    for (int i = 0; i < n; i++) {
      heif_image_handle* h = nullptr;
      if (heif_context_get_image_handle(ctx, ids[i], &h).code != heif_error_Ok) continue;
      heif_item_id buf[16];
      heif_image_handle_get_list_of_region_item_ids(h, buf, 16);
      heif_image_handle_get_list_of_text_item_ids(h, buf, 16);
      heif_image_handle_release(h);
    }
  }
  heif_context_free(ctx);
  return 0;
}
