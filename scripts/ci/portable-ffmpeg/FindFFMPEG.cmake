set(FFMPEG_FOUND TRUE)
set(FFMPEG_INCLUDE_DIRS "${VEYRA_FFMPEG_ROOT}/include")
set(FFMPEG_LIBRARY_DIRS "${VEYRA_FFMPEG_ROOT}/lib")
set(FFMPEG_LIBRARIES
  "${VEYRA_FFMPEG_ROOT}/lib/avcodec.lib"
  "${VEYRA_FFMPEG_ROOT}/lib/avfilter.lib"
  "${VEYRA_FFMPEG_ROOT}/lib/avformat.lib"
  "${VEYRA_FFMPEG_ROOT}/lib/avutil.lib"
  "${VEYRA_FFMPEG_ROOT}/lib/swresample.lib"
  "${VEYRA_FFMPEG_ROOT}/lib/swscale.lib"
)
