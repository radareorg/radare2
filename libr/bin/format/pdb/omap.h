#ifndef OMAP_H
#define OMAP_H

void parse_omap_stream(STpiStream *ss, void *stream, R_STREAM_FILE *stream_file);
void free_omap_stream(STpiStream *ss, void *stream);
ut32 omap_remap(const SOmapStream *omap_stream, ut32 address);

#endif // OMAP_H
