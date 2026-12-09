#include "nce/vulkan_draw.hpp"
#include "nce/native_pipeline_key.hpp"
#include "nce/native_transfer.hpp"
#include "nce/maxwell_ui_shader.hpp"
#include "nce/maxwell_ui_atlas2.hpp"
#include "nce/maxwell_textured_shader.hpp"
#include "nce/maxwell_mrt_shader.hpp"
#include "nce/nso.hpp"
#define VK_USE_PLATFORM_ANDROID_KHR
#include <android/native_window.h>
#include <vulkan/vulkan.h>
#include "nce/android_game.hpp"
#include <algorithm>
#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <list>
#include <memory>
#include <mutex>
#include <cstdlib>
#include <string>
#include <utility>

namespace ns4::nce {
namespace {
void checked(VkResult result,const char *command) {
  if(result!=VK_SUCCESS)
    throw Error("NVDRV_DRAW_VULKAN","vulkan",0,std::string(command)+" VkResult="+std::to_string(int(result)));
}
template<class T> T vk(VkStructureType type) {
  T info{};
  info.sType=type;
  return info;
}
struct Buffer {
  VkBuffer handle=nullptr;
  VkDeviceMemory memory=nullptr;
  void *mapped=nullptr;
  bool coherent=false;
  VkDeviceSize capacity=0;
  void release(VkDevice device) noexcept {
    if(mapped)vkUnmapMemory(device,memory);
    vkDestroyBuffer(device,handle,nullptr);
    vkFreeMemory(device,memory,nullptr);
    *this={};
  }
};
struct Image {
  VkImage handle=nullptr;
  VkDeviceMemory memory=nullptr;
  VkImageView view=nullptr;
  VkDeviceSize allocation_size=0;
  void release(VkDevice device) noexcept {
    vkDestroyImageView(device,view,nullptr);
    vkDestroyImage(device,handle,nullptr);
    vkFreeMemory(device,memory,nullptr);
    *this={};
  }
};
struct ResidentTexture {
  uint32_t width,height;
  VulkanTextureView view;
  std::vector<uint8_t> bytes;
  Image image;
  VkDeviceSize charge() const {return image.allocation_size+bytes.size();}
};
struct ResidentColor {
  uint32_t width=0,height=0;
  VkFormat format=VK_FORMAT_UNDEFINED;
  std::vector<uint8_t> bytes;
  Image image;
};
// P5R nvn_vk.cpp: one device/queue with serialized submission, driver
// pipeline cache retained. NS4 retains its own synchronous private journal.
// Images retained after retirement are private and immutable.
bool use_android_wsi=false; // Protegido por gpu_lock depois da inicialização.
struct VulkanContext {
  VkInstance instance=nullptr;
  VkPhysicalDevice physical=nullptr;
  VkDevice device=nullptr;
  VkQueue queue=nullptr;
  VkPhysicalDeviceMemoryProperties types{};
  VkPhysicalDeviceProperties properties{};
  VkPhysicalDeviceFeatures features{};
  VkPipelineCache pipeline_cache=nullptr;
  VkSubgroupFeatureFlags subgroup_features=0;
  bool draw_parameters=false;
  void validate_shader(std::span<const uint32_t>) const;
  uint32_t family=0;
  uint64_t draws=0;
  // P5R nvn_pipeline.cpp: cache de objetos por estado, não apenas VkPipelineCache.
  // Entradas aposentadas: posse transferida ao draw até sua fence/readback.
  struct RetiredPipeline {std::vector<uint32_t> key;VkPipeline pipeline=nullptr;};
  std::list<RetiredPipeline> retired_pipelines;
  uint64_t pipeline_hits=0,pipeline_misses=0;
  struct RetiredCommands {
    VkCommandPool pool=nullptr;VkCommandBuffer buffer=nullptr;VkFence fence=nullptr;
    VkQueryPool query=nullptr,statistics=nullptr;
  } retired_commands;
  Buffer retired_upload,retired_download;
  std::list<ResidentTexture> retired_textures;
  VkDeviceSize retired_texture_bytes=0;
  std::array<ResidentColor,2> retired_colors;
  struct RetiredAttachment {uint32_t width=0,height=0;VkFormat format=VK_FORMAT_UNDEFINED;VkImageUsageFlags usage=0;Image image;};
  std::array<RetiredAttachment,3> retired_attachments;
  VkDescriptorPool retired_descriptors=nullptr;
  ~VulkanContext(){
    if(device){
      vkDestroyQueryPool(device,retired_commands.statistics,nullptr);
      vkDestroyQueryPool(device,retired_commands.query,nullptr);
      vkDestroyFence(device,retired_commands.fence,nullptr);
      vkDestroyCommandPool(device,retired_commands.pool,nullptr);
      for(auto &entry:retired_pipelines)vkDestroyPipeline(device,entry.pipeline,nullptr);
      for(auto &texture:retired_textures)texture.image.release(device);
      for(auto &color:retired_colors)color.image.release(device);
      for(auto &a:retired_attachments)a.image.release(device);
      vkDestroyDescriptorPool(device,retired_descriptors,nullptr);
      retired_upload.release(device);
      retired_download.release(device);
      vkDestroyPipelineCache(device,pipeline_cache,nullptr);
      vkDestroyDevice(device,nullptr);
    }
    if(instance)vkDestroyInstance(instance,nullptr);
  }
  void initialize(bool persistent);
};
// Ciclo de recursos/fence inspirado em nvn_frames.cpp do P5R (MIT).
struct DrawObjects {
  explicit DrawObjects(VulkanContext &ctx):physical(ctx.physical),device(ctx.device),queue(ctx.queue),types(ctx.types),properties(ctx.properties){}
  VkPhysicalDevice physical=nullptr;
  VkDevice device=nullptr;
  VkQueue queue=nullptr;
  VkPhysicalDeviceMemoryProperties types{};
  VkPhysicalDeviceProperties properties{};
  VkCommandPool commands=nullptr;
  VkFence fence=nullptr;
  VkQueryPool query=nullptr,statistics=nullptr;
  VkRenderPass pass=nullptr;
  VkFramebuffer framebuffer=nullptr;
  VkPipelineLayout layout=nullptr;
  VkPipeline pipeline=nullptr;
  VkDescriptorPool descriptors=nullptr;
  std::array<VkDescriptorSetLayout,3> set_layouts{};
  std::array<VkShaderModule,2> shaders{};
  std::array<VkSampler,4> samplers{};
  Buffer upload,download;
  Image texture,texture2,texture3,texture4,color,color2,depth;

  ~DrawObjects() {
    if(device) {
      vkDestroyPipeline(device,pipeline,nullptr);
      vkDestroyFramebuffer(device,framebuffer,nullptr);
      vkDestroyRenderPass(device,pass,nullptr);
      vkDestroyPipelineLayout(device,layout,nullptr);
      vkDestroyDescriptorPool(device,descriptors,nullptr);
      for(auto handle:set_layouts)vkDestroyDescriptorSetLayout(device,handle,nullptr);
      for(auto handle:shaders)vkDestroyShaderModule(device,handle,nullptr);
      for(auto sampler:samplers)vkDestroySampler(device,sampler,nullptr);
      vkDestroyQueryPool(device,statistics,nullptr);
      vkDestroyQueryPool(device,query,nullptr);
      vkDestroyFence(device,fence,nullptr);
      vkDestroyCommandPool(device,commands,nullptr);
      for(auto *image:{&texture,&texture2,&texture3,&texture4,&color,&color2,&depth})image->release(device);
      upload.release(device);
      download.release(device);
    }
  }
  uint32_t memory_type(uint32_t mask,VkMemoryPropertyFlags required,VkMemoryPropertyFlags prefer) {
    for(const auto flags:{required|prefer,required}) {
      for(uint32_t i=0;i<types.memoryTypeCount;++i)
        if((mask&(1u<<i)) && (types.memoryTypes[i].propertyFlags&flags)==flags)return i;
    }
    throw Error("NVDRV_DRAW_VULKAN","vulkan",0,"memory type compatível indisponível");
  }
  VkDeviceMemory allocate(VkMemoryRequirements req,uint32_t type) {
    auto info=vk<VkMemoryAllocateInfo>(VK_STRUCTURE_TYPE_MEMORY_ALLOCATE_INFO);
    info.allocationSize=req.size;
    info.memoryTypeIndex=type;
    VkDeviceMemory result=nullptr;
    checked(vkAllocateMemory(device,&info,nullptr,&result),"vkAllocateMemory");
    return result;
  }
  void buffer(Buffer &out,size_t size,VkBufferUsageFlags usage) {
    auto info=vk<VkBufferCreateInfo>(VK_STRUCTURE_TYPE_BUFFER_CREATE_INFO);
    info.size=size;
    info.usage=usage;
    checked(vkCreateBuffer(device,&info,nullptr,&out.handle),"vkCreateBuffer");
    VkMemoryRequirements req;
    vkGetBufferMemoryRequirements(device,out.handle,&req);
    auto type=memory_type(req.memoryTypeBits,VK_MEMORY_PROPERTY_HOST_VISIBLE_BIT,VK_MEMORY_PROPERTY_HOST_COHERENT_BIT);
    out.coherent=types.memoryTypes[type].propertyFlags&VK_MEMORY_PROPERTY_HOST_COHERENT_BIT;
    out.memory=allocate(req,type);
    checked(vkBindBufferMemory(device,out.handle,out.memory,0),"vkBindBufferMemory");
    checked(vkMapMemory(device,out.memory,0,VK_WHOLE_SIZE,0,&out.mapped),"vkMapMemory");
    out.capacity=size;
  }
  void image(Image &out,uint32_t w,uint32_t h,VkFormat format,VkImageUsageFlags usage,VkImageAspectFlags aspect,
             VkComponentMapping components={}) {
    VkImageFormatProperties caps;
    checked(vkGetPhysicalDeviceImageFormatProperties(physical,format,VK_IMAGE_TYPE_2D,
              VK_IMAGE_TILING_OPTIMAL,usage,0,&caps),"vkGetPhysicalDeviceImageFormatProperties");
    if(w>caps.maxExtent.width || h>caps.maxExtent.height || !(caps.sampleCounts&VK_SAMPLE_COUNT_1_BIT))
      throw Error("NVDRV_DRAW_VULKAN","vulkan",0,"extensão ou amostragem do attachment indisponível");
    auto info=vk<VkImageCreateInfo>(VK_STRUCTURE_TYPE_IMAGE_CREATE_INFO);
    info.imageType=VK_IMAGE_TYPE_2D;
    info.format=format;
    info.extent={w,h,1};
    info.arrayLayers=info.mipLevels=1;
    info.samples=VK_SAMPLE_COUNT_1_BIT;
    info.tiling=VK_IMAGE_TILING_OPTIMAL;
    info.usage=usage;
    checked(vkCreateImage(device,&info,nullptr,&out.handle),"vkCreateImage");
    VkMemoryRequirements req;
    vkGetImageMemoryRequirements(device,out.handle,&req);
    out.allocation_size=req.size;
    out.memory=allocate(req,memory_type(req.memoryTypeBits,0,VK_MEMORY_PROPERTY_DEVICE_LOCAL_BIT));
    checked(vkBindImageMemory(device,out.handle,out.memory,0),"vkBindImageMemory");
    auto view=vk<VkImageViewCreateInfo>(VK_STRUCTURE_TYPE_IMAGE_VIEW_CREATE_INFO);
    view.image=out.handle;
    view.viewType=VK_IMAGE_VIEW_TYPE_2D;
    view.format=format;
    view.components=components;
    view.subresourceRange={aspect,0,1,0,1};
    checked(vkCreateImageView(device,&view,nullptr,&out.view),"vkCreateImageView");
  }
};
void VulkanContext::initialize(bool persistent){
  auto app=vk<VkApplicationInfo>(VK_STRUCTURE_TYPE_APPLICATION_INFO);
  app.apiVersion=VK_API_VERSION_1_1;
  auto ici=vk<VkInstanceCreateInfo>(VK_STRUCTURE_TYPE_INSTANCE_CREATE_INFO);
  ici.pApplicationInfo=&app;
  const char *surface_extensions[]={VK_KHR_SURFACE_EXTENSION_NAME,VK_KHR_ANDROID_SURFACE_EXTENSION_NAME};
  if(use_android_wsi){ici.enabledExtensionCount=2;ici.ppEnabledExtensionNames=surface_extensions;}
  checked(vkCreateInstance(&ici,nullptr,&instance),"vkCreateInstance");
  uint32_t n=0;
  checked(vkEnumeratePhysicalDevices(instance,&n,nullptr),"vkEnumeratePhysicalDevices(count)");
  std::vector<VkPhysicalDevice> devices(n);
  checked(vkEnumeratePhysicalDevices(instance,&n,devices.data()),"vkEnumeratePhysicalDevices");
  for(const auto candidate:devices) {
    vkGetPhysicalDeviceProperties(candidate,&properties);
    if(properties.apiVersion>=VK_API_VERSION_1_1 && properties.vendorID==0x13b5) {
      physical=candidate;
      break;
    }
  }
  if(!physical)throw Error("NVDRV_DRAW_VULKAN","vulkan",0,"driver Mali Vulkan 1.1 indisponível");
  vkGetPhysicalDeviceMemoryProperties(physical,&types);
  auto subgroup=vk<VkPhysicalDeviceSubgroupProperties>(VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SUBGROUP_PROPERTIES);
  auto device_properties=vk<VkPhysicalDeviceProperties2>(VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_PROPERTIES_2);
  device_properties.pNext=&subgroup;
  const auto physical_properties2=reinterpret_cast<PFN_vkGetPhysicalDeviceProperties2>(
    vkGetInstanceProcAddr(instance,"vkGetPhysicalDeviceProperties2"));
  auto draw_features=vk<VkPhysicalDeviceShaderDrawParametersFeatures>(VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_SHADER_DRAW_PARAMETERS_FEATURES);
  auto supported_features=vk<VkPhysicalDeviceFeatures2>(VK_STRUCTURE_TYPE_PHYSICAL_DEVICE_FEATURES_2);
  supported_features.pNext=&draw_features;
  const auto physical_features2=reinterpret_cast<PFN_vkGetPhysicalDeviceFeatures2>(
    vkGetInstanceProcAddr(instance,"vkGetPhysicalDeviceFeatures2"));
  if(!physical_properties2 || !physical_features2)
    throw Error("NVDRV_DRAW_VULKAN","vulkan",0,"funções de consulta Vulkan 1.1 indisponíveis");
  physical_properties2(physical,&device_properties);
  subgroup_features=subgroup.supportedOperations;
  physical_features2(physical,&supported_features);
  const auto &supported=supported_features.features;
  draw_parameters=draw_features.shaderDrawParameters;
  features.occlusionQueryPrecise=supported.occlusionQueryPrecise;
  features.pipelineStatisticsQuery=std::getenv("NS4_PRIVATE_PIPELINE_STATS")?supported.pipelineStatisticsQuery:VK_FALSE;
  if(std::getenv("NS4_PRIVATE_PIPELINE_STATS"))
    std::fprintf(stderr,"MAXWELL_PIPELINE_STATS_CAP enabled=%u\n",features.pipelineStatisticsQuery);
  features.independentBlend=supported.independentBlend;
  features.shaderImageGatherExtended=supported.shaderImageGatherExtended;
  vkGetPhysicalDeviceQueueFamilyProperties(physical,&n,nullptr);
  std::vector<VkQueueFamilyProperties> families(n);
  vkGetPhysicalDeviceQueueFamilyProperties(physical,&n,families.data());
  family=0;
  while(family<n && !(families[family].queueFlags&VK_QUEUE_GRAPHICS_BIT))++family;
  if(family==n)throw Error("NVDRV_DRAW_VULKAN","vulkan",0,"fila gráfica indisponível");
  float priority=1;
  auto qc=vk<VkDeviceQueueCreateInfo>(VK_STRUCTURE_TYPE_DEVICE_QUEUE_CREATE_INFO);
  qc.queueFamilyIndex=family;qc.queueCount=1;qc.pQueuePriorities=&priority;
  auto dc=vk<VkDeviceCreateInfo>(VK_STRUCTURE_TYPE_DEVICE_CREATE_INFO);
  dc.queueCreateInfoCount=1;dc.pQueueCreateInfos=&qc;dc.pEnabledFeatures=&features;
  dc.pNext=&draw_features;
  const char *swapchain_extension=VK_KHR_SWAPCHAIN_EXTENSION_NAME;
  if(use_android_wsi){dc.enabledExtensionCount=1;dc.ppEnabledExtensionNames=&swapchain_extension;}
  checked(vkCreateDevice(physical,&dc,nullptr,&device),"vkCreateDevice");
  vkGetDeviceQueue(device,family,0,&queue);
  if(persistent){
    const auto cache=vk<VkPipelineCacheCreateInfo>(VK_STRUCTURE_TYPE_PIPELINE_CACHE_CREATE_INFO);
    checked(vkCreatePipelineCache(device,&cache,nullptr,&pipeline_cache),"vkCreatePipelineCache");
  }
  std::fprintf(stderr,"NVN_VK_CAPS vendor=%x device=%x api=%x graphics_family=%u compute_queue=%d independent_blend=%u dual_src_blend=%u geometry=%u tessellation=%u bc=%u astc_ldr=%u max_color_attachments=%u max_vertex_attributes=%u precise_query_enabled=%u\n",
    properties.vendorID,properties.deviceID,properties.apiVersion,family,int(bool(families[family].queueFlags&VK_QUEUE_COMPUTE_BIT)),
    supported.independentBlend,supported.dualSrcBlend,supported.geometryShader,supported.tessellationShader,supported.textureCompressionBC,supported.textureCompressionASTC_LDR,
    properties.limits.maxColorAttachments,properties.limits.maxVertexInputAttributes,features.occlusionQueryPrecise);
}
void VulkanContext::validate_shader(std::span<const uint32_t> words) const {
  const auto reject=[](uint64_t reason) {
    throw Error("NVDRV_DRAW_SHADER_CAPABILITY","vulkan",reason,"módulo fora do perfil efetivo Vulkan 1.1");
  };
  if(words.size()<5 || words[0]!=0x07230203 || words[1]<0x10000 || words[1]>0x10300)
    reject(words.size()<2?0:words[1]);
  for(size_t i=5;i<words.size();) {
    const auto count=words[i]>>16,op=words[i]&0xffff;
    if(!count || count>words.size()-i)reject(i);
    if(op==17) {
      if(count!=2)reject(i);
      const auto capability=words[i+1];
      switch(capability) {
        case 0: case 1: case 46: case 47: case 50: break; // Matrix, Shader, Buffer, ImageQuery
        case 25: if(!features.shaderImageGatherExtended)reject(capability);break;
        case 64: if(!(subgroup_features&VK_SUBGROUP_FEATURE_BALLOT_BIT))reject(capability);break;
        case 65: if(!(subgroup_features&VK_SUBGROUP_FEATURE_SHUFFLE_BIT))reject(capability);break;
        case 4427: if(!draw_parameters)reject(capability);break;
        default: reject(capability);
      }
    }
    i+=count;
  }
}
void transition(VkCommandBuffer cb,const Image &im,VkImageAspectFlags aspect,
                VkImageLayout before,VkImageLayout after,VkPipelineStageFlags source,VkPipelineStageFlags destination,
                VkAccessFlags available,VkAccessFlags visible) {
  auto barrier=vk<VkImageMemoryBarrier>(VK_STRUCTURE_TYPE_IMAGE_MEMORY_BARRIER);
  barrier.srcAccessMask=available;
  barrier.dstAccessMask=visible;
  barrier.oldLayout=before;
  barrier.newLayout=after;
  barrier.srcQueueFamilyIndex=barrier.dstQueueFamilyIndex=VK_QUEUE_FAMILY_IGNORED;
  barrier.image=im.handle;
  barrier.subresourceRange={aspect,0,1,0,1};
  vkCmdPipelineBarrier(cb,source,destination,0,0,nullptr,0,nullptr,1,&barrier);
}
VkBufferImageCopy region(VkDeviceSize offset,uint32_t width,uint32_t height,VkImageAspectFlags aspect) {
  VkBufferImageCopy copy{};
  copy.bufferOffset=offset;
  copy.imageSubresource={aspect,0,0,1};
  copy.imageExtent={width,height,1};
  return copy;
}
std::mutex gpu_lock;
std::unique_ptr<VulkanContext> shared_context;
bool quarantined=false;
}

void enable_android_presentation() {
  std::lock_guard lock(gpu_lock);
  if(shared_context && !use_android_wsi)
    throw Error("ANDROID_WSI","vulkan",0,"WSI requer extensões habilitadas na criação do device");
  use_android_wsi=true;
}

namespace {
// P5R nvn_vk.cpp: make_swapchain/gpu_present. Os uploads permanecem
// privados. A apresentação usa a imagem adquirida e o mesmo VkDevice.
struct AndroidSwapchain {
  VulkanContext &ctx;
  ANativeWindow *window;
  uint64_t generation;
  VkSurfaceKHR surface=nullptr;
  VkSwapchainKHR swapchain=nullptr;
  VkExtent2D extent{};
  std::vector<VkImage> images;
  std::vector<VkSemaphore> rendered; // A imagem adquirida aposenta o present anterior.
  struct Slot {
    std::unique_ptr<DrawObjects> resources;
    VkSemaphore acquired=nullptr;
    VkCommandBuffer command=nullptr;
    uint32_t width=0,height=0;
  };
  std::array<Slot,2> slots;
  unsigned next_slot=0;
  bool submitted=false,force_opaque=false;
  std::vector<uint8_t> last_presented;
  uint32_t last_width=0,last_height=0;
  uint64_t duplicate_count=0;
  const bool skip_identical=std::getenv("NS4_NATIVE_REFERENCE_PERF")==nullptr;

  AndroidSwapchain(VulkanContext &c,ANativeWindow *w,uint64_t g):ctx(c),window(w),generation(g) {
    ANativeWindow_acquire(window);
  }
  ~AndroidSwapchain() {
    if(submitted)vkQueueWaitIdle(ctx.queue); // Apenas na perda/recriação da janela.
    for(auto &slot:slots)vkDestroySemaphore(ctx.device,slot.acquired,nullptr);
    for(auto sem:rendered)vkDestroySemaphore(ctx.device,sem,nullptr);
    vkDestroySwapchainKHR(ctx.device,swapchain,nullptr);
    vkDestroySurfaceKHR(ctx.instance,surface,nullptr);
    ANativeWindow_release(window);
  }
  void initialize() {
    auto surface_info=vk<VkAndroidSurfaceCreateInfoKHR>(VK_STRUCTURE_TYPE_ANDROID_SURFACE_CREATE_INFO_KHR);
    surface_info.window=window;
    checked(vkCreateAndroidSurfaceKHR(ctx.instance,&surface_info,nullptr,&surface),"vkCreateAndroidSurfaceKHR");
    VkBool32 present=false;
    checked(vkGetPhysicalDeviceSurfaceSupportKHR(ctx.physical,ctx.family,surface,&present),"surface queue support");
    VkSurfaceCapabilitiesKHR caps{};
    checked(vkGetPhysicalDeviceSurfaceCapabilitiesKHR(ctx.physical,surface,&caps),"surface capabilities");
    std::fprintf(stderr,"ANDROID_WSI_CAPS present=%u usage=%x alpha=%x transforms=%x current=%x extent=%ux%u\n",
      present,caps.supportedUsageFlags,caps.supportedCompositeAlpha,caps.supportedTransforms,
      caps.currentTransform,caps.currentExtent.width,caps.currentExtent.height);
    if(!present || !(caps.supportedUsageFlags&VK_IMAGE_USAGE_TRANSFER_DST_BIT) ||
       !(caps.supportedTransforms&VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR))
      throw Error("ANDROID_WSI","vulkan",0,"surface sem fila, blit ou transform identidade");
    uint32_t count=0;
    checked(vkGetPhysicalDeviceSurfaceFormatsKHR(ctx.physical,surface,&count,nullptr),"surface format count");
    std::vector<VkSurfaceFormatKHR> formats(count);
    checked(vkGetPhysicalDeviceSurfaceFormatsKHR(ctx.physical,surface,&count,formats.data()),"surface formats");
    const auto rgba=VK_FORMAT_R8G8B8A8_UNORM;
    VkFormatProperties src{};
    vkGetPhysicalDeviceFormatProperties(ctx.physical,rgba,&src);
    if((src.optimalTilingFeatures&(VK_FORMAT_FEATURE_BLIT_SRC_BIT|VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT))!=
       (VK_FORMAT_FEATURE_BLIT_SRC_BIT|VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT))
      throw Error("ANDROID_WSI","vulkan",0,"RGBA8 sem blit linear");
    VkFormat format=VK_FORMAT_UNDEFINED;
    for(const auto &f:formats) {
      if(f.colorSpace!=VK_COLOR_SPACE_SRGB_NONLINEAR_KHR)continue;
      const auto candidate=f.format==VK_FORMAT_UNDEFINED?rgba:f.format;
      if(candidate!=rgba && candidate!=VK_FORMAT_B8G8R8A8_UNORM)continue;
      VkFormatProperties dst{};
      vkGetPhysicalDeviceFormatProperties(ctx.physical,candidate,&dst);
      if(dst.optimalTilingFeatures&VK_FORMAT_FEATURE_BLIT_DST_BIT){format=candidate;break;}
    }
    if(format==VK_FORMAT_UNDEFINED)throw Error("ANDROID_WSI","vulkan",0,"swapchain sem formato RGBA/BGRA UNORM");
    extent=caps.currentExtent;
    if(extent.width==UINT32_MAX) {
      extent.width=std::clamp(uint32_t(std::max(1,ANativeWindow_getWidth(window))),caps.minImageExtent.width,caps.maxImageExtent.width);
      extent.height=std::clamp(uint32_t(std::max(1,ANativeWindow_getHeight(window))),caps.minImageExtent.height,caps.maxImageExtent.height);
    }
    if(!extent.width || !extent.height)throw Error("ANDROID_WSI","vulkan",0,"surface sem tamanho");
    auto swap=vk<VkSwapchainCreateInfoKHR>(VK_STRUCTURE_TYPE_SWAPCHAIN_CREATE_INFO_KHR);
    swap.surface=surface;
    swap.minImageCount=std::max(caps.minImageCount,3u);
    if(caps.maxImageCount)swap.minImageCount=std::min(swap.minImageCount,caps.maxImageCount);
    swap.imageFormat=format;
    swap.imageColorSpace=VK_COLOR_SPACE_SRGB_NONLINEAR_KHR;
    swap.imageExtent=extent;
    swap.imageArrayLayers=1;
    swap.imageUsage=VK_IMAGE_USAGE_TRANSFER_DST_BIT;
    swap.imageSharingMode=VK_SHARING_MODE_EXCLUSIVE;
    swap.preTransform=VK_SURFACE_TRANSFORM_IDENTITY_BIT_KHR;
    for(auto mode:{VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR,VK_COMPOSITE_ALPHA_INHERIT_BIT_KHR,
                   VK_COMPOSITE_ALPHA_PRE_MULTIPLIED_BIT_KHR,VK_COMPOSITE_ALPHA_POST_MULTIPLIED_BIT_KHR})
      if(caps.supportedCompositeAlpha&mode){swap.compositeAlpha=mode;break;}
    if(!swap.compositeAlpha)throw Error("ANDROID_WSI","vulkan",0,"composite alpha indisponível");
    force_opaque=swap.compositeAlpha!=VK_COMPOSITE_ALPHA_OPAQUE_BIT_KHR;
    swap.presentMode=VK_PRESENT_MODE_FIFO_KHR;
    swap.clipped=VK_TRUE;
    checked(vkCreateSwapchainKHR(ctx.device,&swap,nullptr,&swapchain),"vkCreateSwapchainKHR");
    checked(vkGetSwapchainImagesKHR(ctx.device,swapchain,&count,nullptr),"swapchain image count");
    images.resize(count);
    rendered.resize(count);
    checked(vkGetSwapchainImagesKHR(ctx.device,swapchain,&count,images.data()),"swapchain images");
    auto semaphore=vk<VkSemaphoreCreateInfo>(VK_STRUCTURE_TYPE_SEMAPHORE_CREATE_INFO);
    for(auto &sem:rendered)checked(vkCreateSemaphore(ctx.device,&semaphore,nullptr,&sem),"present semaphore");
    for(auto &slot:slots)checked(vkCreateSemaphore(ctx.device,&semaphore,nullptr,&slot.acquired),"acquire semaphore");
    std::fprintf(stderr,"ANDROID_WSI_SWAPCHAIN generation=%" PRIu64 " width=%u height=%u images=%u format=%d\n",
                 generation,extent.width,extent.height,count,int(format));
  }
  bool present(const ViFrame &frame,bool &accepted) {
    const auto w=frame.width,h=frame.height;
    const auto bytes=uint64_t(w)*h*4;
    if(!w || !h || bytes>0x800000 || bytes!=frame.rgba.size())return true;
    // Só uma imagem realmente aceita nesta geração pode dispensar outro
    // upload. A aquisição VI, digest, fence e release guest já ocorreram.
    if(skip_identical && frame.source.nvmap && last_width==w && last_height==h &&
       last_presented.size()==bytes && std::equal(frame.rgba.begin(),frame.rgba.end(),last_presented.begin())) {
      ++duplicate_count;
      if(duplicate_count<=4 || duplicate_count%30==0)
        std::fprintf(stderr,"ANDROID_WSI_DUPLICATE seq=%" PRIu64 " total=%" PRIu64 "\n",frame.source.sequence,duplicate_count);
      return true;
    }
    auto &slot=slots[next_slot];
    if(slot.resources) {
      const auto status=vkGetFenceStatus(ctx.device,slot.resources->fence);
      if(status==VK_NOT_READY)return true; // Worker de apresentação tem política latest-only.
      checked(status,"present slot fence");
    }
    if(!slot.resources || slot.width!=w || slot.height!=h) {
      auto resources=std::make_unique<DrawObjects>(ctx);
      resources->buffer(resources->upload,bytes,VK_BUFFER_USAGE_TRANSFER_SRC_BIT);
      resources->image(resources->color,w,h,VK_FORMAT_R8G8B8A8_UNORM,
        VK_IMAGE_USAGE_TRANSFER_SRC_BIT|VK_IMAGE_USAGE_TRANSFER_DST_BIT|VK_IMAGE_USAGE_SAMPLED_BIT,VK_IMAGE_ASPECT_COLOR_BIT);
      auto pool=vk<VkCommandPoolCreateInfo>(VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO);
      pool.queueFamilyIndex=ctx.family;
      checked(vkCreateCommandPool(ctx.device,&pool,nullptr,&resources->commands),"present pool");
      auto allocate=vk<VkCommandBufferAllocateInfo>(VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO);
      allocate.commandPool=resources->commands;
      allocate.level=VK_COMMAND_BUFFER_LEVEL_PRIMARY;allocate.commandBufferCount=1;
      checked(vkAllocateCommandBuffers(ctx.device,&allocate,&slot.command),"present command");
      auto fence=vk<VkFenceCreateInfo>(VK_STRUCTURE_TYPE_FENCE_CREATE_INFO);
      fence.flags=VK_FENCE_CREATE_SIGNALED_BIT;
      checked(vkCreateFence(ctx.device,&fence,nullptr,&resources->fence),"present fence");
      slot.resources=std::move(resources);slot.width=w;slot.height=h;
    }
    uint32_t index;
    const auto acquire=vkAcquireNextImageKHR(ctx.device,swapchain,4000000,slot.acquired,nullptr,&index);
    if(acquire==VK_TIMEOUT || acquire==VK_NOT_READY)return true;
    if(acquire==VK_ERROR_OUT_OF_DATE_KHR || acquire==VK_ERROR_SURFACE_LOST_KHR)return false;
    if(acquire!=VK_SUBOPTIMAL_KHR)checked(acquire,"vkAcquireNextImageKHR");
    auto &r=*slot.resources;
    std::memcpy(r.upload.mapped,frame.rgba.data(),bytes);
    if(force_opaque) {
      auto *present_rgba=static_cast<uint8_t*>(r.upload.mapped);
      for(size_t i=3;i<bytes;i+=4)present_rgba[i]=255;
    }
    if(!r.upload.coherent) {
      auto range=vk<VkMappedMemoryRange>(VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE);
      range.memory=r.upload.memory;range.size=VK_WHOLE_SIZE;
      checked(vkFlushMappedMemoryRanges(ctx.device,1,&range),"present upload flush");
    }
    auto cb=slot.command;
    checked(vkResetCommandPool(ctx.device,r.commands,0),"present reset pool");
    auto begin=vk<VkCommandBufferBeginInfo>(VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO);
    begin.flags=VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
    checked(vkBeginCommandBuffer(cb,&begin),"present begin");
    constexpr auto aspect=VK_IMAGE_ASPECT_COLOR_BIT;
    constexpr auto transfer=VK_PIPELINE_STAGE_TRANSFER_BIT;
    constexpr auto dst=VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
    constexpr auto src=VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL;
    constexpr auto write=VK_ACCESS_TRANSFER_WRITE_BIT;
    transition(cb,r.color,aspect,VK_IMAGE_LAYOUT_UNDEFINED,dst,VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,transfer,0,write);
    const auto copy=region(0,w,h,aspect);
    vkCmdCopyBufferToImage(cb,r.upload.handle,r.color.handle,dst,1,&copy);
    transition(cb,r.color,aspect,dst,src,transfer,transfer,write,VK_ACCESS_TRANSFER_READ_BIT);
    Image screen{};screen.handle=images[index];
    transition(cb,screen,aspect,VK_IMAGE_LAYOUT_UNDEFINED,dst,VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,transfer,0,write);
    const auto fitted_width=std::min<uint64_t>(extent.width,uint64_t(extent.height)*w/h);
    const auto fitted_height=std::min<uint64_t>(extent.height,uint64_t(extent.width)*h/w);
    if(fitted_width!=extent.width || fitted_height!=extent.height) {
      const VkClearColorValue black{{0.f,0.f,0.f,1.f}};
      const VkImageSubresourceRange range{aspect,0,1,0,1};
      vkCmdClearColorImage(cb,screen.handle,dst,&black,1,&range);
      transition(cb,screen,aspect,dst,dst,transfer,transfer,write,write);
    }
    const auto x=int32_t((extent.width-fitted_width)/2),y=int32_t((extent.height-fitted_height)/2);
    VkImageBlit blit{};
    blit.srcSubresource=blit.dstSubresource={aspect,0,0,1};
    blit.srcOffsets[1]={int32_t(w),int32_t(h),1};
    blit.dstOffsets[0]={x,y,0};
    blit.dstOffsets[1]={x+int32_t(fitted_width),y+int32_t(fitted_height),1};
    vkCmdBlitImage(cb,r.color.handle,src,screen.handle,dst,1,&blit,VK_FILTER_LINEAR);
    transition(cb,screen,aspect,dst,VK_IMAGE_LAYOUT_PRESENT_SRC_KHR,transfer,VK_PIPELINE_STAGE_BOTTOM_OF_PIPE_BIT,write,0);
    checked(vkEndCommandBuffer(cb),"present end");
    auto submit=vk<VkSubmitInfo>(VK_STRUCTURE_TYPE_SUBMIT_INFO);
    const VkPipelineStageFlags wait_stage=transfer;
    submit.waitSemaphoreCount=1;submit.pWaitSemaphores=&slot.acquired;submit.pWaitDstStageMask=&wait_stage;
    submit.commandBufferCount=1;submit.pCommandBuffers=&cb;
    submit.signalSemaphoreCount=1;submit.pSignalSemaphores=&rendered[index];
    checked(vkResetFences(ctx.device,1,&r.fence),"present reset fence");
    checked(vkQueueSubmit(ctx.queue,1,&submit,r.fence),"present vkQueueSubmit");
    submitted=true;next_slot=(next_slot+1)%slots.size();
    auto info=vk<VkPresentInfoKHR>(VK_STRUCTURE_TYPE_PRESENT_INFO_KHR);
    info.waitSemaphoreCount=1;info.pWaitSemaphores=&rendered[index];
    info.swapchainCount=1;info.pSwapchains=&swapchain;info.pImageIndices=&index;
    const auto result=vkQueuePresentKHR(ctx.queue,&info);
    if(result==VK_ERROR_OUT_OF_DATE_KHR || result==VK_ERROR_SURFACE_LOST_KHR)return false;
    if(result!=VK_SUBOPTIMAL_KHR)checked(result,"vkQueuePresentKHR");
    accepted=true;
    if(skip_identical && frame.source.nvmap) {
      try {last_presented.assign(frame.rgba.begin(),frame.rgba.end());last_width=w;last_height=h;}
      catch(const std::bad_alloc &) {last_presented.clear();last_width=last_height=0;}
    }
    if(frame.source.sequence<=16 || frame.source.sequence%30==0)
      std::fprintf(stderr,"ANDROID_WSI_PRESENT_ACCEPTED seq=%" PRIu64 " nvmap=%u fence=%u:%u source=%s result=%d\n",
        frame.source.sequence,frame.source.nvmap,frame.source.fence_id,frame.source.fence_value,frame.source.sha256.c_str(),int(result));
    return true;
  }
};
std::unique_ptr<AndroidSwapchain> android_swapchain;
}

bool present_android_frame(ANativeWindow *window,uint64_t generation,const ViFrame *frame) {
  using Clock=std::chrono::steady_clock;
  const bool profile=frame && (frame->source.sequence%16==0 || frame->source.sequence==1);
  const auto begin=profile?Clock::now():Clock::time_point{};
  std::lock_guard lock(gpu_lock);
  const auto admitted=profile?Clock::now():Clock::time_point{};
  struct Measure {
    bool active;uint64_t seq;Clock::time_point begin,admitted;
    ~Measure(){if(active)std::fprintf(stderr,"ANDROID_WSI_COST seq=%" PRIu64 " lock_us=%lld work_us=%lld\n",seq,
      (long long)std::chrono::duration_cast<std::chrono::microseconds>(admitted-begin).count(),
      (long long)std::chrono::duration_cast<std::chrono::microseconds>(Clock::now()-admitted).count());}
  } measure{profile,frame?frame->source.sequence:0,begin,admitted};
  if(quarantined)return false;
  if(android_swapchain && (android_swapchain->window!=window || android_swapchain->generation!=generation))
    android_swapchain.reset();
  if(!window || !frame)return false;
  try {
    if(!shared_context){auto ctx=std::make_unique<VulkanContext>();ctx->initialize(true);shared_context=std::move(ctx);}
    if(!android_swapchain) {
      auto swap=std::make_unique<AndroidSwapchain>(*shared_context,window,generation);
      swap->initialize();
      android_swapchain=std::move(swap);
    }
    bool accepted=false;
    if(!android_swapchain->present(*frame,accepted))android_swapchain.reset();
    return accepted;
  } catch(const std::exception &e) {
    std::fprintf(stderr,"ANDROID_WSI_ERROR %s\n",e.what());
    android_swapchain.reset();
    return false;
  }
}


bool execute_nvn_private_clear(const NvnClearWork &w){
  std::lock_guard lock(gpu_lock);
  if(quarantined||!w.width||!w.height||w.width>2048||w.height>2048)return false;
  try {
    if(!shared_context){auto candidate=std::make_unique<VulkanContext>();candidate->initialize(true);shared_context=std::move(candidate);std::fprintf(stderr,"NVN_VK_CONTEXT_CREATE persistent=1\n");}
    auto &ctx=*shared_context;auto lifetime=std::make_unique<DrawObjects>(ctx);auto &v=*lifetime;
    constexpr auto aspect=VK_IMAGE_ASPECT_COLOR_BIT;const size_t size=size_t(w.width)*w.height*4;
    v.image(v.color,w.width,w.height,VK_FORMAT_R8G8B8A8_UNORM,VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT|VK_IMAGE_USAGE_TRANSFER_DST_BIT|VK_IMAGE_USAGE_TRANSFER_SRC_BIT,aspect);
    v.buffer(v.download,size,VK_BUFFER_USAGE_TRANSFER_DST_BIT);
    auto cp=vk<VkCommandPoolCreateInfo>(VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO);cp.queueFamilyIndex=ctx.family;checked(vkCreateCommandPool(v.device,&cp,nullptr,&v.commands),"nvn clear pool");
    auto alloc=vk<VkCommandBufferAllocateInfo>(VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO);alloc.commandPool=v.commands;alloc.level=VK_COMMAND_BUFFER_LEVEL_PRIMARY;alloc.commandBufferCount=1;
    VkCommandBuffer cb;checked(vkAllocateCommandBuffers(v.device,&alloc,&cb),"nvn clear cmd");
    auto begin=vk<VkCommandBufferBeginInfo>(VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO);begin.flags=VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;checked(vkBeginCommandBuffer(cb,&begin),"nvn clear begin");
    transition(cb,v.color,aspect,VK_IMAGE_LAYOUT_UNDEFINED,VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,VK_PIPELINE_STAGE_TRANSFER_BIT,0,VK_ACCESS_TRANSFER_WRITE_BIT);
    VkClearColorValue color{};std::copy(w.color.begin(),w.color.end(),color.float32);VkImageSubresourceRange range{aspect,0,1,0,1};
    vkCmdClearColorImage(cb,v.color.handle,VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,&color,1,&range);
    transition(cb,v.color,aspect,VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,VK_PIPELINE_STAGE_TRANSFER_BIT,VK_PIPELINE_STAGE_TRANSFER_BIT,VK_ACCESS_TRANSFER_WRITE_BIT,VK_ACCESS_TRANSFER_READ_BIT);
    auto copy=region(0,w.width,w.height,aspect);vkCmdCopyImageToBuffer(cb,v.color.handle,VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,v.download.handle,1,&copy);
    auto host=vk<VkMemoryBarrier>(VK_STRUCTURE_TYPE_MEMORY_BARRIER);host.srcAccessMask=VK_ACCESS_TRANSFER_WRITE_BIT;host.dstAccessMask=VK_ACCESS_HOST_READ_BIT;vkCmdPipelineBarrier(cb,VK_PIPELINE_STAGE_TRANSFER_BIT,VK_PIPELINE_STAGE_HOST_BIT,0,1,&host,0,nullptr,0,nullptr);
    checked(vkEndCommandBuffer(cb),"nvn clear end");auto fi=vk<VkFenceCreateInfo>(VK_STRUCTURE_TYPE_FENCE_CREATE_INFO);checked(vkCreateFence(v.device,&fi,nullptr,&v.fence),"nvn clear fence");auto submit=vk<VkSubmitInfo>(VK_STRUCTURE_TYPE_SUBMIT_INFO);submit.commandBufferCount=1;submit.pCommandBuffers=&cb;
    auto result=vkQueueSubmit(v.queue,1,&submit,v.fence);if(result==VK_ERROR_DEVICE_LOST)quarantined=true;checked(result,"nvn clear submit");
    result=vkWaitForFences(v.device,1,&v.fence,VK_TRUE,5000000000ull);if(result!=VK_SUCCESS){quarantined=true;if(result!=VK_ERROR_DEVICE_LOST){(void)lifetime.release();(void)shared_context.release();}checked(result,"nvn clear wait");}
    if(!v.download.coherent){auto mapped=vk<VkMappedMemoryRange>(VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE);mapped.memory=v.download.memory;mapped.size=VK_WHOLE_SIZE;checked(vkInvalidateMappedMemoryRanges(v.device,1,&mapped),"nvn clear readback");}
    return nvn_verify_clear(w,{static_cast<const uint8_t*>(v.download.mapped),size});
  }catch(const Error& e){std::fprintf(stderr,"NVN_HOST_PRIVATE_CLEAR_ERROR %s\n",e.what());return false;}
}

VulkanDrawOutput execute_vulkan_draw(const VulkanDrawInput &in,std::span<const uint32_t> vs,
                                     std::span<const uint32_t> fs) {
  using Clock=std::chrono::steady_clock;
  static const bool profile_enabled=std::getenv("NS4_PROFILE_RUNTIME")!=nullptr;
  const auto entered=profile_enabled?Clock::now():Clock::time_point{};
  std::lock_guard lock(gpu_lock);
  static uint64_t draw_ordinal=0;
  const bool profile=profile_enabled && (++draw_ordinal%16==1 || in.width<=32 ||
                                        std::getenv("NS4_PRIVATE_REPLAY_COMPARE"));
  const auto admitted=profile?Clock::now():Clock::time_point{};
  if(quarantined)throw Error("NVDRV_DRAW_VULKAN","vulkan",0,"fila anterior não aposentada");
  const auto pixels=uint64_t(in.width)*in.height, texels=uint64_t(in.texture_width)*in.texture_height;
  const auto depth_pixels=uint64_t(in.depth_width)*in.depth_height;
  const bool has_depth=depth_pixels!=0;
  const bool indexed=in.profile==VulkanDrawProfile::IndexedTextured;
  const bool composed=in.profile==VulkanDrawProfile::CompositedUi;
  const bool ui=indexed || composed;
  const bool mrt=in.profile==VulkanDrawProfile::MultiTextureMrt;
  const bool sampled=ui || mrt || in.profile==VulkanDrawProfile::TexturedCbuf3;
  const bool solid=in.profile==VulkanDrawProfile::SolidCbuf8;
  const auto *textured_shader=(!ui && sampled)?find_textured_shader(in.shader_windows_sha256[0],in.shader_windows_sha256[1]):nullptr;
  const bool strip_shader=textured_shader==&textured_strip;
  const bool unpack=textured_shader==&textured_1y_unpack;
  const bool dual=in.profile==VulkanDrawProfile::TexturedCbuf3 && (textured_shader==&textured_1y_dual || is_dual_fixture(in.shader_windows_sha256[0],in.shader_windows_sha256[1]));
  const bool post=in.profile==VulkanDrawProfile::TexturedCbuf3 && (textured_shader==&textured_1y_post || is_post_fixture(in.shader_windows_sha256[0],in.shader_windows_sha256[1]));
  const bool no_fragment_cb=unpack || dual;
  const auto r32=[](const VulkanTextureView &v){return v.format==VulkanTextureFormat::R32Float || v.format==VulkanTextureFormat::R32Uint;};
  const auto *index_shader=ui?find_ui_shader(in.shader_windows_sha256[0],in.shader_windows_sha256[1]):nullptr;
  const bool dynamic_cbuf=index_shader && index_shader->dynamic_cbuf;
  const auto texels2=uint64_t(in.texture2_width)*in.texture2_height;
  const bool two_textures=mrt || dual || (composed && index_shader && index_shader->texture_words[1]);
  const bool fragment_cb_active=post || (composed && index_shader && index_shader->fragment_cb_size);
  const auto extra_valid=[](const VulkanDrawInput::ExtraTexture &t){
    const auto texels=uint64_t(t.width)*t.height;
    return texels && texels<=0x200000 && t.width<=4096 && t.height<=4096 && t.view.valid() &&
      t.view.format!=VulkanTextureFormat::R32Uint && t.view.format!=VulkanTextureFormat::R8 &&
      t.bytes.size()==texels*t.view.texel_bytes();
  };
  if((mrt && (!(is_mrt_pair(in.shader_windows_sha256[0],in.shader_windows_sha256[1]) || is_mrt_fixture(in.shader_windows_sha256[0],in.shader_windows_sha256[1])) ||
      in.vertex_constants.size()!=mrt_vertex_bytes || in.fragment_constants.size()!=mrt_fragment_bytes ||
      in.color2.size()!=pixels*4 || in.color2_write_mask>15 ||
      in.texture_views[0].format==VulkanTextureFormat::R32Uint || in.texture_views[1].format==VulkanTextureFormat::R32Uint ||
      !extra_valid(in.extra_textures[0]) || !extra_valid(in.extra_textures[1]))) ||
     (!mrt && (!in.color2.empty() || in.color2_write_mask || in.color2_rg16f || in.extra_textures!=std::array<VulkanDrawInput::ExtraTexture,2>{})) ||
     (!sampled && !solid) || !pixels || std::max({pixels,texels,texels2,depth_pixels})>0x200000 ||
     in.triangle_strip!=strip_shader || (in.triangle_strip && in.count<3) ||
     (sampled && !texels) ||
     (sampled && !ui && !mrt && !post && (in.vertex_constants.size()!=(no_fragment_cb?72u:96u) || in.fragment_constants.size()!=(no_fragment_cb?0u:100u))) ||
     (post && (in.vertex_constants.size()!=post_vertex_bytes || in.fragment_constants.size()!=post_fragment1_bytes || in.vertex_constants2.size()!=post_fragment3_bytes)) ||
     (!ui && (in.texture_views[0].format==VulkanTextureFormat::R8 || in.texture_views[1].format==VulkanTextureFormat::R8)) ||
     (!unpack && !mrt && !dual && !post && (r32(in.texture_views[0]) || r32(in.texture_views[1]) || in.texture_views[0].format==VulkanTextureFormat::Rg16Float || in.texture_views[1].format==VulkanTextureFormat::Rg16Float)) ||
     ((dual || post) && (in.texture_views[0].format==VulkanTextureFormat::R32Uint || in.texture_views[1].format==VulkanTextureFormat::R32Uint)) ||
     (unpack && (has_depth || in.depth_write || in.stencil_test || in.depth_compare!=7 ||
       (in.texture_views[0].format==VulkanTextureFormat::R32Uint && (!in.texture_views[0].nearest_min || !in.texture_views[0].nearest_mag)))) ||
     (ui && (!index_shader || index_shader->arrays!=composed || has_depth ||
             in.vertex_constants.size()!=(dynamic_cbuf?index_shader->vertex_cb_size:0u) ||
             ((dynamic_cbuf || composed)?in.vertex_constants2.empty():in.vertex_constants2.size()!=index_shader->vertex_cb2_span) ||
             in.vertex_constants2.size()>0x10000 || in.vertex_constants2.size()%4 ||
             in.fragment_constants.size()!=index_shader->fragment_cb_size)) ||
     (indexed && (in.first || in.count>4096 || uint64_t(in.count)*2!=in.indices.size())) ||
     (!indexed && (in.additive_destination || !in.indices.empty())) ||
     (in.ui_blend_factors && (!ui || !valid_blend_factors(*in.ui_blend_factors) || in.color_source_one || in.alpha_source_one || in.additive_destination)) ||
     (!ui && (in.color_source_one || in.alpha_source_one || (!post && !in.vertex_constants2.empty()))) ||
     (two_textures?!texels2:(in.texture2_width || in.texture2_height)) ||
     in.texture2.size()!=texels2*in.texture_views[1].texel_bytes() ||
     (solid && (in.texture_width || in.texture_height || !in.texture.empty() ||
                in.vertex_constants.size()!=0x40 || in.fragment_constants.size()!=0x50)) ||
     !in.texture_views[0].valid() || !in.texture_views[1].valid() ||
     in.color.size()!=pixels*4 || in.texture.size()!=texels*in.texture_views[0].texel_bytes() || in.depth.size()!=depth_pixels*4 ||
     in.stencil.size()!=depth_pixels ||
     (has_depth?(in.depth_width<in.width || in.depth_height<in.height):
       (in.depth_width || in.depth_height || in.depth_write || in.depth_compare!=7 || in.stencil_test)) ||
     (in.stencil_test && (!in.stencil_test->faces[0].valid() || !in.stencil_test->faces[1].valid())) ||
     in.color_write_mask>15 || in.depth_compare>7 || !in.vertex_stride || in.vertex_attributes.empty() ||
     (!indexed && in.vertices.size()<(uint64_t(in.first)+in.count)*in.vertex_stride) ||
     !in.count || vs.empty() || fs.empty())
    throw Error("NVDRV_DRAW_VULKAN","vulkan",0,"tamanhos incompatíveis com o pipeline");
  // Rejeita layout inconsistente antes de criar VkInstance/recursos.
  const auto layout=vertex_layout_tag(in.vertex_stride,in.vertex_attributes);
  if(strip_shader && layout!=textured_strip_layout)throw Error("NVDRV_DRAW_VULKAN","vulkan",0,"layout de vértices do strip");
  if((mrt || dual || post) && layout!=textured_float2_layout)throw Error("NVDRV_DRAW_VULKAN","vulkan",0,"MRT layout");
  if(ui && layout!=index_shader->layout)
    throw Error("NVDRV_DRAW_VULKAN","vulkan",0,"layout de vértices UI inválido");
  if(composed && !ui_array_cb2_range(*index_shader,in.vertices,in.first,in.count,in.vertex_constants2.size()))
    throw Error("NVDRV_DRAW_VULKAN","vulkan",0,"CBUF2 de composição fora do binding");
  if(dynamic_cbuf) {
    const bool bound=index_shader==&indexed_atlas2_shader
      ? atlas2_indexed_range(in.vertex_constants,in.vertex_constants2.size(),in.vertices,in.indices)
      : atlas_dynamic_range(in.vertex_constants,in.vertex_constants2.size(),index_shader->vertex_cb_size/4);
    if(!bound)throw Error("NVDRV_DRAW_VULKAN","vulkan",0,"CBUF2 atlas fora do binding");
  }
  if(indexed) {
    for(size_t i=0;i<in.indices.size();i+=2) {
      const size_t index=unsigned(in.indices[i])|(unsigned(in.indices[i+1])<<8);
      if((index+1)*in.vertex_stride>in.vertices.size())
        throw Error("NVDRV_DRAW_VULKAN","vulkan",0,"índice fora do staging de vértices");
    }
  }
  // Retain the old per-draw lifetime unless explicitly opted in by the 1T runner.
  const bool persistent=use_android_wsi || std::getenv("NS4_VK_PERSISTENT")!=nullptr;
  std::unique_ptr<VulkanContext> local;
  auto &owner=persistent?shared_context:local;
  if(!owner){
    auto candidate=std::make_unique<VulkanContext>();candidate->initialize(persistent);owner=std::move(candidate);
    std::fprintf(stderr,"NVN_VK_CONTEXT_CREATE persistent=%d\n",int(persistent));
  }
  auto &ctx=*owner;
  auto lifetime=std::make_unique<DrawObjects>(ctx);
  auto &v=*lifetime;
  const auto &features=ctx.features;const auto family=ctx.family;
  const auto uniform_limit=v.properties.limits.maxUniformBufferRange;
  if(mrt && (v.properties.limits.maxColorAttachments<2 || v.properties.limits.maxPerStageDescriptorSamplers<4 ||
      v.properties.limits.maxPerStageDescriptorSampledImages<4 || (!features.independentBlend && in.color2_write_mask!=in.color_write_mask)))
    throw Error("NVDRV_DRAW_VULKAN","vulkan",0,"MRT device limits");
  if(dual && (v.properties.limits.maxPerStageDescriptorSamplers<2 || v.properties.limits.maxPerStageDescriptorSampledImages<2))throw Error("NVDRV_DRAW_VULKAN","vulkan",0,"dual texture device limits");
  if(std::max({in.vertex_constants.size(),in.vertex_constants2.size(),in.fragment_constants.size()})>uniform_limit)
    throw Error("NVDRV_DRAW_VULKAN","vulkan",uniform_limit,"binding excede maxUniformBufferRange");
  constexpr auto rgba=VK_FORMAT_R8G8B8A8_UNORM;
  constexpr auto z24=VK_FORMAT_D24_UNORM_S8_UINT;
  constexpr auto color=VK_IMAGE_ASPECT_COLOR_BIT;
  constexpr auto depth=VK_IMAGE_ASPECT_DEPTH_BIT;
  constexpr auto stencil=VK_IMAGE_ASPECT_STENCIL_BIT;
  // A textura privada só pode ser reutilizada por conteúdo e view idênticos.
  // Adaptado do retirement por slot de P5R nvn_frames.cpp (MIT).
  const bool retain_textures=persistent && !std::getenv("NS4_VK_REFERENCE_UPLOADS");
  const bool retain_colors=retain_textures && std::getenv("NS4_VK_RESIDENT_COLOR");
  constexpr VkDeviceSize texture_budget=24u*1024u*1024u;
  struct TextureTransfer {
    Image *image=nullptr;
    uint32_t width=0,height=0;
    VulkanTextureView view;
    std::span<const uint8_t> bytes;
    std::vector<uint8_t> matched_bytes;
    bool needs_upload() const {return image && matched_bytes.empty();}
  };
  std::array<TextureTransfer,4> textures;
  const auto sampled_image=[&](unsigned slot,Image &image,uint32_t width,uint32_t height,const VulkanTextureView &view,
                               std::span<const uint8_t> bytes) {
    auto &transfer=textures[slot];
    transfer.image=&image;
    transfer.width=width;
    transfer.height=height;
    transfer.view=view;
    transfer.bytes=bytes;
    if(retain_textures) {
      const auto hit=std::find_if(ctx.retired_textures.begin(),ctx.retired_textures.end(),[&](const auto &saved) {
        return saved.width==width && saved.height==height && saved.view==view &&
          saved.bytes.size()==bytes.size() && std::memcmp(saved.bytes.data(),bytes.data(),bytes.size())==0;
      });
      if(hit!=ctx.retired_textures.end()) {
        ctx.retired_texture_bytes-=hit->charge();
        image=std::exchange(hit->image,{});
        transfer.matched_bytes=std::move(hit->bytes);
        ctx.retired_textures.erase(hit);
        return;
      }
    }
    const auto format=view.format==VulkanTextureFormat::Rgb565?VK_FORMAT_R5G6B5_UNORM_PACK16:
      view.format==VulkanTextureFormat::R32Float?VK_FORMAT_R32_SFLOAT:
      view.format==VulkanTextureFormat::R32Uint?VK_FORMAT_R32_UINT:
      view.format==VulkanTextureFormat::Rg16Float?VK_FORMAT_R16G16_SFLOAT:
      view.format==VulkanTextureFormat::R8?VK_FORMAT_R8_UNORM:rgba;
    VkFormatProperties format_props{};
    vkGetPhysicalDeviceFormatProperties(v.physical,format,&format_props);
    if(!(format_props.optimalTilingFeatures&VK_FORMAT_FEATURE_SAMPLED_IMAGE_BIT))
      throw Error("NVDRV_DRAW_VULKAN","vulkan",format,"formato de textura indisponível");
    if((!view.nearest_min || !view.nearest_mag) &&
       !(format_props.optimalTilingFeatures&VK_FORMAT_FEATURE_SAMPLED_IMAGE_FILTER_LINEAR_BIT))
      throw Error("NVDRV_DRAW_VULKAN","vulkan",format,"filtro linear de textura indisponível");
    constexpr std::array components{VK_COMPONENT_SWIZZLE_IDENTITY,VK_COMPONENT_SWIZZLE_ZERO,
      VK_COMPONENT_SWIZZLE_ONE,VK_COMPONENT_SWIZZLE_R,VK_COMPONENT_SWIZZLE_G,
      VK_COMPONENT_SWIZZLE_B,VK_COMPONENT_SWIZZLE_A};
    const auto &c=view.components;
    const VkComponentMapping swizzle{components[size_t(c[0])],components[size_t(c[1])],
                                     components[size_t(c[2])],components[size_t(c[3])]};
    v.image(image,width,height,format,VK_IMAGE_USAGE_TRANSFER_DST_BIT|VK_IMAGE_USAGE_SAMPLED_BIT,color,swizzle);
  };
  if(sampled)sampled_image(0,v.texture,in.texture_width,in.texture_height,in.texture_views[0],in.texture);
  if(two_textures)sampled_image(1,v.texture2,in.texture2_width,in.texture2_height,in.texture_views[1],in.texture2);
  if(mrt)for(unsigned i=0;i<2;++i) {
    const auto &t=in.extra_textures[i];
    sampled_image(2+i,i?v.texture4:v.texture3,t.width,t.height,t.view,t.bytes);
  }
  const auto rgba2=in.color2_rg16f?VK_FORMAT_R16G16_SFLOAT:rgba;
  const bool transfer_fast=persistent && !std::getenv("NS4_NATIVE_REFERENCE_TRANSFER");
  constexpr VkImageUsageFlags color_usage=VK_IMAGE_USAGE_TRANSFER_DST_BIT|VK_IMAGE_USAGE_COLOR_ATTACHMENT_BIT|VK_IMAGE_USAGE_TRANSFER_SRC_BIT;
  const VkImageUsageFlags depth_usage=VK_IMAGE_USAGE_TRANSFER_DST_BIT|VK_IMAGE_USAGE_DEPTH_STENCIL_ATTACHMENT_BIT|
    (in.zeta_write()?VkImageUsageFlags(VK_IMAGE_USAGE_TRANSFER_SRC_BIT):VkImageUsageFlags(0));
  unsigned attachments_reused=0;
  const auto take_attachment=[&](unsigned slot,Image &image,uint32_t w,uint32_t h,VkFormat format,VkImageUsageFlags usage,VkImageAspectFlags aspect){
    auto &saved=ctx.retired_attachments[slot];
    if(transfer_fast && saved.image.handle && saved.width==w && saved.height==h && saved.format==format && saved.usage==usage){
      image=std::exchange(saved.image,{});++attachments_reused;
    } else v.image(image,w,h,format,usage,aspect);
  };
  const auto attachment=[&](unsigned slot,Image &image,VkFormat format,std::span<const uint8_t> before) {
    auto &saved=ctx.retired_colors[slot];
    if(retain_colors && saved.image.handle && saved.width==in.width && saved.height==in.height &&
       saved.format==format && saved.bytes.size()==before.size() &&
       std::memcmp(saved.bytes.data(),before.data(),before.size())==0) {
      image=std::exchange(saved.image,{});
      return true;
    }
    take_attachment(slot,image,in.width,in.height,format,color_usage,color);
    return false;
  };
  bool resident_color2=false;
  if(mrt) {
    VkFormatProperties props{};vkGetPhysicalDeviceFormatProperties(v.physical,rgba2,&props);
    if(!(props.optimalTilingFeatures&VK_FORMAT_FEATURE_COLOR_ATTACHMENT_BIT))throw Error("NVDRV_DRAW_VULKAN","vulkan",rgba2,"MRT color format unsupported");
    resident_color2=attachment(1,v.color2,rgba2,in.color2);
  }
  const bool resident_color=attachment(0,v.color,rgba,in.color);
  if(has_depth)take_attachment(2,v.depth,in.depth_width,in.depth_height,z24,depth_usage,depth|stencil);
  const auto clear0=transfer_fast && !resident_color?native_rgba_clear(in.color):std::nullopt;
  const auto clear2=transfer_fast && mrt && !resident_color2 && !in.color2_rg16f?native_rgba_clear(in.color2):std::nullopt;
  const auto clearz=transfer_fast && has_depth?native_zeta_clear(in.depth,in.stencil):std::nullopt;
  const bool read0=!transfer_fast || in.color_write_mask!=0;
  const bool read2=mrt && (!transfer_fast || in.color2_rg16f || in.color2_write_mask!=0);
  const size_t clear_saved=(clear0?in.color.size():0)+(clear2?in.color2.size():0)+(clearz?in.depth.size()+in.stencil.size():0);
  const size_t read_saved=(read0?0:in.color.size())+(mrt&&!read2?in.color2.size():0);
  const auto alignment=std::max<VkDeviceSize>(4,v.properties.limits.minUniformBufferOffsetAlignment);
  const auto tex_upload=[&](unsigned i) {
    return textures[i].needs_upload()?textures[i].bytes:std::span<const uint8_t>{};
  };
  const std::span<const uint8_t> extra_constants=post?std::span<const uint8_t>(in.vertex_constants2):
    composed?std::span<const uint8_t>(in.fragment_constants):std::span<const uint8_t>{};
  const std::array<std::span<const uint8_t>,13> data{
    in.vertices,in.vertex_constants,ui?in.vertex_constants2:in.fragment_constants,
    tex_upload(0),(resident_color || clear0)?std::span<const uint8_t>{}:std::span<const uint8_t>(in.color),
    clearz?std::span<const uint8_t>{}:std::span<const uint8_t>(in.depth),clearz?std::span<const uint8_t>{}:std::span<const uint8_t>(in.stencil),in.indices,tex_upload(1),extra_constants,
    tex_upload(2),tex_upload(3),(resident_color2 || clear2)?std::span<const uint8_t>{}:std::span<const uint8_t>(in.color2)};
  std::array<VkDeviceSize,data.size()> offsets{};
  VkDeviceSize size=0;
  for(size_t i=0;i<data.size();++i) {
    offsets[i]=(size+alignment-1)&~(alignment-1);
    size=offsets[i]+data[i].size();
  }
  const VkDeviceSize color2_download=read0?in.color.size():0,depth_download=color2_download+(read2?in.color2.size():0),stencil_download=depth_download+in.depth.size();
  const VkDeviceSize download_size=in.zeta_write()?stencil_download+in.stencil.size():depth_download;
  // P5R nvn_frames: a faixa pode ser reutilizada depois da aposentadoria.
  // Aqui há um slot síncrono por direção e a posse sai do cache no submit.
  // Uma falha após submit deixa os buffers em DrawObjects para quarentena.
  constexpr VkDeviceSize staging_cache_limit=16u*1024u*1024u;
  const auto take_staging=[&](Buffer &buffer,Buffer &retired,VkDeviceSize bytes,VkBufferUsageFlags usage) {
    if(persistent && retired.capacity>=bytes) {
      buffer=std::exchange(retired,{});
      return true;
    }
    v.buffer(buffer,bytes,usage);
    return false;
  };
  const bool upload_reused=take_staging(v.upload,ctx.retired_upload,size,VK_BUFFER_USAGE_TRANSFER_SRC_BIT|
    VK_BUFFER_USAGE_VERTEX_BUFFER_BIT|VK_BUFFER_USAGE_UNIFORM_BUFFER_BIT|VK_BUFFER_USAGE_INDEX_BUFFER_BIT);
  const bool download_reused=take_staging(v.download,ctx.retired_download,std::max<VkDeviceSize>(4,download_size),VK_BUFFER_USAGE_TRANSFER_DST_BIT);
  for(size_t i=0;i<data.size();++i)
    if(!data[i].empty())std::memcpy(static_cast<uint8_t*>(v.upload.mapped)+offsets[i],data[i].data(),data[i].size());
  auto mapped=vk<VkMappedMemoryRange>(VK_STRUCTURE_TYPE_MAPPED_MEMORY_RANGE);
  mapped.memory=v.upload.memory;mapped.size=VK_WHOLE_SIZE;
  if(!v.upload.coherent)checked(vkFlushMappedMemoryRanges(v.device,1,&mapped),"vkFlushMappedMemoryRanges");

  const uint32_t vertex_binding_index=ui?2u:sampled?4u:9u;
  const uint32_t secondary_binding_index=(mrt || post)?20u:ui?3u:sampled?22u:27u;
  const VkDescriptorSetLayoutBinding uniforms[]={
    {0,VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER,1,VK_SHADER_STAGE_VERTEX_BIT|VK_SHADER_STAGE_FRAGMENT_BIT,nullptr},
    {vertex_binding_index,VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER,1,VK_SHADER_STAGE_VERTEX_BIT,nullptr},
    {secondary_binding_index,VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER,1,
     ui?VK_SHADER_STAGE_VERTEX_BIT:VK_SHADER_STAGE_FRAGMENT_BIT,nullptr},
    {post?22u:21u,VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER,1,VK_SHADER_STAGE_FRAGMENT_BIT,nullptr}};
  const VkDescriptorSetLayoutBinding texture_bindings[]={
    {128,VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER,1,VK_SHADER_STAGE_FRAGMENT_BIT,nullptr},
    {129,VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER,1,VK_SHADER_STAGE_FRAGMENT_BIT,nullptr},
    {130,VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER,1,VK_SHADER_STAGE_FRAGMENT_BIT,nullptr},
    {131,VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER,1,VK_SHADER_STAGE_FRAGMENT_BIT,nullptr}};
  auto sets=vk<VkDescriptorSetLayoutCreateInfo>(VK_STRUCTURE_TYPE_DESCRIPTOR_SET_LAYOUT_CREATE_INFO);
  sets.bindingCount=no_fragment_cb?2u:fragment_cb_active?4u:3u;sets.pBindings=uniforms;
  checked(vkCreateDescriptorSetLayout(v.device,&sets,nullptr,&v.set_layouts[0]),"vkCreateDescriptorSetLayout(ubo)");
  sets.bindingCount=0;sets.pBindings=nullptr;
  checked(vkCreateDescriptorSetLayout(v.device,&sets,nullptr,&v.set_layouts[1]),"vkCreateDescriptorSetLayout(empty)");
  sets.bindingCount=mrt?4u:two_textures?2u:sampled?1u:0u;sets.pBindings=sampled?texture_bindings:nullptr;
  checked(vkCreateDescriptorSetLayout(v.device,&sets,nullptr,&v.set_layouts[2]),"vkCreateDescriptorSetLayout(texture)");
  auto pl=vk<VkPipelineLayoutCreateInfo>(VK_STRUCTURE_TYPE_PIPELINE_LAYOUT_CREATE_INFO);
  pl.setLayoutCount=v.set_layouts.size();pl.pSetLayouts=v.set_layouts.data();
  checked(vkCreatePipelineLayout(v.device,&pl,nullptr,&v.layout),"vkCreatePipelineLayout");
  const bool descriptors_reused=transfer_fast && ctx.retired_descriptors;
  if(descriptors_reused){
    v.descriptors=std::exchange(ctx.retired_descriptors,nullptr);
    checked(vkResetDescriptorPool(v.device,v.descriptors,0),"vkResetDescriptorPool retired");
  }else{
    const VkDescriptorPoolSize pool_counts[]={{VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER,transfer_fast?4u:no_fragment_cb?2u:fragment_cb_active?4u:3u},{VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER,transfer_fast?4u:mrt?4u:two_textures?2u:1u}};
    auto dp=vk<VkDescriptorPoolCreateInfo>(VK_STRUCTURE_TYPE_DESCRIPTOR_POOL_CREATE_INFO);
    dp.maxSets=3;dp.poolSizeCount=(transfer_fast || sampled)?2u:1u;dp.pPoolSizes=pool_counts;
    checked(vkCreateDescriptorPool(v.device,&dp,nullptr,&v.descriptors),"vkCreateDescriptorPool");
  }
  auto alloc=vk<VkDescriptorSetAllocateInfo>(VK_STRUCTURE_TYPE_DESCRIPTOR_SET_ALLOCATE_INFO);
  alloc.descriptorPool=v.descriptors;alloc.descriptorSetCount=3;alloc.pSetLayouts=v.set_layouts.data();
  std::array<VkDescriptorSet,3> bindings{};
  checked(vkAllocateDescriptorSets(v.device,&alloc,bindings.data()),"vkAllocateDescriptorSets");
  const auto make_sampler=[&](unsigned index) {
    const auto &view=index<2?in.texture_views[index]:in.extra_textures[index-2].view;
    auto sampler=vk<VkSamplerCreateInfo>(VK_STRUCTURE_TYPE_SAMPLER_CREATE_INFO);
    sampler.minFilter=view.nearest_min?VK_FILTER_NEAREST:VK_FILTER_LINEAR;
    sampler.magFilter=view.nearest_mag?VK_FILTER_NEAREST:VK_FILTER_LINEAR;
    sampler.addressModeU=sampler.addressModeV=sampler.addressModeW=VK_SAMPLER_ADDRESS_MODE_CLAMP_TO_EDGE;
    sampler.mipmapMode=VK_SAMPLER_MIPMAP_MODE_NEAREST; // A view tem apenas o nível zero.
    checked(vkCreateSampler(v.device,&sampler,nullptr,&v.samplers[index]),"vkCreateSampler");
  };
  if(sampled)make_sampler(0);
  if(two_textures)make_sampler(1);
  if(mrt){make_sampler(2);make_sampler(3);}
  const VkDescriptorBufferInfo vc{v.upload.handle,offsets[1],in.vertex_constants.size()};
  const VkDescriptorBufferInfo secondary{v.upload.handle,offsets[2],data[2].size()};
  const VkDescriptorBufferInfo fragment_cb{v.upload.handle,offsets[9],data[9].size()};
  const VkDescriptorImageInfo image_binding{v.samplers[0],v.texture.view,VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL};
  const VkDescriptorImageInfo image_binding2{v.samplers[1],v.texture2.view,VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL};
  auto write=vk<VkWriteDescriptorSet>(VK_STRUCTURE_TYPE_WRITE_DESCRIPTOR_SET);
  write.dstSet=bindings[0];write.dstBinding=vertex_binding_index;write.descriptorCount=1;
  write.descriptorType=VK_DESCRIPTOR_TYPE_UNIFORM_BUFFER;write.pBufferInfo=&vc;
  if(!in.vertex_constants.empty())vkUpdateDescriptorSets(v.device,1,&write,0,nullptr);
  write.dstBinding=secondary_binding_index;write.pBufferInfo=&secondary;
  if(!no_fragment_cb)vkUpdateDescriptorSets(v.device,1,&write,0,nullptr);
  if(fragment_cb_active) {
    write.dstBinding=post?22u:21u;write.pBufferInfo=&fragment_cb;
    vkUpdateDescriptorSets(v.device,1,&write,0,nullptr);
  }
  if(sampled) {
    write.dstSet=bindings[2];write.dstBinding=128;write.pBufferInfo=nullptr;
    write.descriptorType=VK_DESCRIPTOR_TYPE_COMBINED_IMAGE_SAMPLER;write.pImageInfo=&image_binding;
    vkUpdateDescriptorSets(v.device,1,&write,0,nullptr);
    if(two_textures) {
      write.dstBinding=129;write.pImageInfo=&image_binding2;
      vkUpdateDescriptorSets(v.device,1,&write,0,nullptr);
    }
    if(mrt)for(unsigned i=0;i<2;++i) {
      const VkDescriptorImageInfo binding{v.samplers[i+2],textures[i+2].image->view,VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL};
      write.dstBinding=130+i;write.pImageInfo=&binding;vkUpdateDescriptorSets(v.device,1,&write,0,nullptr);
    }
  }

  // Variante render pass 1.1. O backing existente já foi carregado no attachment.
  std::vector<VkAttachmentDescription> attachments{
    {0,rgba,VK_SAMPLE_COUNT_1_BIT,VK_ATTACHMENT_LOAD_OP_LOAD,VK_ATTACHMENT_STORE_OP_STORE,
     VK_ATTACHMENT_LOAD_OP_DONT_CARE,VK_ATTACHMENT_STORE_OP_DONT_CARE,
     VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL},
    {0,z24,VK_SAMPLE_COUNT_1_BIT,VK_ATTACHMENT_LOAD_OP_LOAD,
     in.zeta_write()?VK_ATTACHMENT_STORE_OP_STORE:VK_ATTACHMENT_STORE_OP_DONT_CARE,
     VK_ATTACHMENT_LOAD_OP_LOAD,in.zeta_write()?VK_ATTACHMENT_STORE_OP_STORE:VK_ATTACHMENT_STORE_OP_DONT_CARE,
     VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL}};
  const std::array<VkAttachmentReference,2> color_refs{{{0,VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL},{1,VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL}}};
  if(mrt){auto color_desc=attachments[0];color_desc.format=rgba2;attachments.insert(attachments.begin()+1,color_desc);}
  if(!has_depth)attachments.pop_back();
  const VkAttachmentReference depth_ref{mrt?2u:1u,VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL};
  VkSubpassDescription sub{};
  sub.pipelineBindPoint=VK_PIPELINE_BIND_POINT_GRAPHICS;
  sub.colorAttachmentCount=mrt?2u:1u;sub.pColorAttachments=color_refs.data();sub.pDepthStencilAttachment=has_depth?&depth_ref:nullptr;
  auto pass=vk<VkRenderPassCreateInfo>(VK_STRUCTURE_TYPE_RENDER_PASS_CREATE_INFO);
  pass.attachmentCount=uint32_t(attachments.size());pass.pAttachments=attachments.data();pass.subpassCount=1;pass.pSubpasses=&sub;
  checked(vkCreateRenderPass(v.device,&pass,nullptr,&v.pass),"vkCreateRenderPass");
  auto fb=vk<VkFramebufferCreateInfo>(VK_STRUCTURE_TYPE_FRAMEBUFFER_CREATE_INFO);
  std::vector<VkImageView> views{v.color.view};if(mrt)views.push_back(v.color2.view);if(has_depth)views.push_back(v.depth.view);
  fb.renderPass=v.pass;fb.attachmentCount=pass.attachmentCount;fb.pAttachments=views.data();
  fb.width=in.width;fb.height=in.height;fb.layers=1;
  checked(vkCreateFramebuffer(v.device,&fb,nullptr,&v.framebuffer),"vkCreateFramebuffer");
  ctx.validate_shader(vs);ctx.validate_shader(fs);
  const bool cache_pipelines=(use_android_wsi || (persistent && std::getenv("NS4_VK_REUSE_PIPELINES"))) &&
    !std::getenv("NS4_NATIVE_REFERENCE_PERF");
  std::vector<uint32_t> pipeline_key;
  if(cache_pipelines) {
    try {pipeline_key=native_pipeline_key(in,vs,fs,vertex_binding_index,secondary_binding_index,
      no_fragment_cb?2u:fragment_cb_active?4u:3u,mrt?4u:two_textures?2u:sampled?1u:0u,post,ui,has_depth,mrt,uint32_t(rgba2));}
    catch(const std::bad_alloc &) {pipeline_key.clear();}
  }
  bool pipeline_hit=false;
  if(!pipeline_key.empty()) {
    const auto hit=std::find_if(ctx.retired_pipelines.begin(),ctx.retired_pipelines.end(),
      [&](const auto &entry){return entry.key==pipeline_key;});
    if(hit!=ctx.retired_pipelines.end()) {
      v.pipeline=std::exchange(hit->pipeline,nullptr);
      ctx.retired_pipelines.erase(hit);pipeline_hit=true;++ctx.pipeline_hits;
      if(ctx.pipeline_hits==1)std::fprintf(stderr,"NS4_NATIVE_PIPELINE_FIRST_HIT\n");
    } else ++ctx.pipeline_misses;
  }
  std::array<VkPipelineShaderStageCreateInfo,2> stages{};
  if(!pipeline_hit)for(unsigned i=0;i<2;++i) {
    const auto code=i==0?vs:fs;
    auto shader=vk<VkShaderModuleCreateInfo>(VK_STRUCTURE_TYPE_SHADER_MODULE_CREATE_INFO);
    shader.codeSize=code.size_bytes();shader.pCode=code.data();
    checked(vkCreateShaderModule(v.device,&shader,nullptr,&v.shaders[i]),"vkCreateShaderModule");
    stages[i]=vk<VkPipelineShaderStageCreateInfo>(VK_STRUCTURE_TYPE_PIPELINE_SHADER_STAGE_CREATE_INFO);
    stages[i].stage=i==0?VK_SHADER_STAGE_VERTEX_BIT:VK_SHADER_STAGE_FRAGMENT_BIT;
    stages[i].module=v.shaders[i];stages[i].pName="main";
  }
  // O mesmo executor atende float2 (8074) e float3 (8086) com stride próprio.
  const VkVertexInputBindingDescription vertex_binding{0,in.vertex_stride,VK_VERTEX_INPUT_RATE_VERTEX};
  std::vector<VkVertexInputAttributeDescription> attrs;
  attrs.reserve(in.vertex_attributes.size());
  for(const auto &a:in.vertex_attributes) {
    const auto raw=a.maxwell_format&~0x1fu;
    const auto format=raw==0x31e00000u?VK_FORMAT_R16G16_SSCALED:raw==0x11400000u?rgba:
      raw==0x29400000u?VK_FORMAT_R8G8B8A8_USCALED:
      raw==0x38800000u?VK_FORMAT_R32G32_SFLOAT:raw==0x38200000u?VK_FORMAT_R32G32B32A32_SFLOAT:VK_FORMAT_R32G32B32_SFLOAT;
    VkFormatProperties vertex_format{};
    vkGetPhysicalDeviceFormatProperties(v.physical,format,&vertex_format);
    if(!(vertex_format.bufferFeatures&VK_FORMAT_FEATURE_VERTEX_BUFFER_BIT))
      throw Error("NVDRV_DRAW_VULKAN","vulkan",format,"formato de atributo não suportado");
    if(!ui && (raw==0x31e00000u || raw==0x11400000u || raw==0x29400000u))
      throw Error("NVDRV_DRAW_VULKAN","vulkan",format,"atributo não pertence ao perfil");
    attrs.push_back({a.location,0,format,a.offset});
  }
  auto vertex=vk<VkPipelineVertexInputStateCreateInfo>(VK_STRUCTURE_TYPE_PIPELINE_VERTEX_INPUT_STATE_CREATE_INFO);
  vertex.vertexBindingDescriptionCount=1;vertex.pVertexBindingDescriptions=&vertex_binding;
  vertex.vertexAttributeDescriptionCount=uint32_t(attrs.size());vertex.pVertexAttributeDescriptions=attrs.data();
  auto assembly=vk<VkPipelineInputAssemblyStateCreateInfo>(VK_STRUCTURE_TYPE_PIPELINE_INPUT_ASSEMBLY_STATE_CREATE_INFO);
  assembly.topology=in.triangle_strip?VK_PRIMITIVE_TOPOLOGY_TRIANGLE_STRIP:VK_PRIMITIVE_TOPOLOGY_TRIANGLE_LIST;
  const auto &vp=in.viewport;
  const VkViewport viewport{vp[0],vp[1],vp[2],vp[3],vp[4],vp[5]};
  const VkRect2D scissor{{int32_t(in.scissor[0]),int32_t(in.scissor[1])},{in.scissor[2],in.scissor[3]}};
  auto vpstate=vk<VkPipelineViewportStateCreateInfo>(VK_STRUCTURE_TYPE_PIPELINE_VIEWPORT_STATE_CREATE_INFO);
  vpstate.viewportCount=1;vpstate.pViewports=&viewport;vpstate.scissorCount=1;vpstate.pScissors=&scissor;
  auto raster=vk<VkPipelineRasterizationStateCreateInfo>(VK_STRUCTURE_TYPE_PIPELINE_RASTERIZATION_STATE_CREATE_INFO);
  raster.polygonMode=VK_POLYGON_MODE_FILL;raster.lineWidth=1;
  auto multisample=vk<VkPipelineMultisampleStateCreateInfo>(VK_STRUCTURE_TYPE_PIPELINE_MULTISAMPLE_STATE_CREATE_INFO);
  multisample.rasterizationSamples=VK_SAMPLE_COUNT_1_BIT;
  auto depth_state=vk<VkPipelineDepthStencilStateCreateInfo>(VK_STRUCTURE_TYPE_PIPELINE_DEPTH_STENCIL_STATE_CREATE_INFO);
  depth_state.depthTestEnable=has_depth?VK_TRUE:VK_FALSE;
  // P5R nvn_pipeline.cpp: independent depth compare and write state.
  depth_state.depthCompareOp=static_cast<VkCompareOp>(in.depth_compare);
  depth_state.depthWriteEnable=in.depth_write?VK_TRUE:VK_FALSE;
  if(in.stencil_test) {
    // P5R nvn_pipeline.cpp (MIT): estado Vulkan separado por face.
    const auto make_face=[](const VulkanStencilFace &face) {
      return VkStencilOpState{static_cast<VkStencilOp>(face.fail),static_cast<VkStencilOp>(face.pass),
        static_cast<VkStencilOp>(face.depth_fail),static_cast<VkCompareOp>(face.compare),
        face.compare_mask,face.write_mask,face.reference};
    };
    depth_state.stencilTestEnable=VK_TRUE;
    depth_state.front=make_face(in.stencil_test->faces[0]);
    depth_state.back=make_face(in.stencil_test->faces[1]);
    raster.frontFace=in.stencil_test->clockwise?VK_FRONT_FACE_CLOCKWISE:VK_FRONT_FACE_COUNTER_CLOCKWISE;
  }
  VkPipelineColorBlendAttachmentState mask{};
  mask.colorWriteMask=in.color_write_mask;
  if(ui || in.triangle_strip) {
    mask.blendEnable=VK_TRUE;
    mask.srcColorBlendFactor=in.color_source_one?VK_BLEND_FACTOR_ONE:VK_BLEND_FACTOR_SRC_ALPHA;
    mask.srcAlphaBlendFactor=in.alpha_source_one?VK_BLEND_FACTOR_ONE:VK_BLEND_FACTOR_SRC_ALPHA;
    mask.dstColorBlendFactor=mask.dstAlphaBlendFactor=in.additive_destination?
      VK_BLEND_FACTOR_ONE:VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA;
    if(in.ui_blend_factors) {
      constexpr std::array<VkBlendFactor,4> factors{VK_BLEND_FACTOR_ZERO,VK_BLEND_FACTOR_ONE,VK_BLEND_FACTOR_SRC_ALPHA,VK_BLEND_FACTOR_ONE_MINUS_SRC_ALPHA};
      const auto &f=*in.ui_blend_factors;
      mask.srcColorBlendFactor=factors[f[0]];mask.dstColorBlendFactor=factors[f[1]];
      mask.srcAlphaBlendFactor=factors[f[2]];mask.dstAlphaBlendFactor=factors[f[3]];
    }
    mask.colorBlendOp=mask.alphaBlendOp=VK_BLEND_OP_ADD;
  }
  auto blend=vk<VkPipelineColorBlendStateCreateInfo>(VK_STRUCTURE_TYPE_PIPELINE_COLOR_BLEND_STATE_CREATE_INFO);
  std::array<VkPipelineColorBlendAttachmentState,2> masks{mask,mask};masks[1].colorWriteMask=in.color2_write_mask;
  blend.attachmentCount=mrt?2u:1u;blend.pAttachments=masks.data();
  auto pipe=vk<VkGraphicsPipelineCreateInfo>(VK_STRUCTURE_TYPE_GRAPHICS_PIPELINE_CREATE_INFO);
  pipe.stageCount=2;pipe.pStages=stages.data();pipe.pVertexInputState=&vertex;pipe.pInputAssemblyState=&assembly;
  pipe.pViewportState=&vpstate;pipe.pRasterizationState=&raster;pipe.pMultisampleState=&multisample;
  pipe.pDepthStencilState=&depth_state;pipe.pColorBlendState=&blend;pipe.layout=v.layout;pipe.renderPass=v.pass;
  if(!pipeline_hit)checked(vkCreateGraphicsPipelines(v.device,ctx.pipeline_cache,1,&pipe,nullptr,&v.pipeline),"vkCreateGraphicsPipelines");
  const auto pipeline_ready=profile?Clock::now():Clock::time_point{};

  VkCommandBuffer cb=nullptr;
  const bool commands_reused=cache_pipelines && ctx.retired_commands.pool;
  if(commands_reused) {
    auto retired=std::exchange(ctx.retired_commands,{});
    v.commands=retired.pool;cb=retired.buffer;v.fence=retired.fence;
    v.query=retired.query;v.statistics=retired.statistics;
    checked(vkResetCommandPool(v.device,v.commands,0),"draw reset retired pool");
  } else {
    auto cp=vk<VkCommandPoolCreateInfo>(VK_STRUCTURE_TYPE_COMMAND_POOL_CREATE_INFO);
    cp.queueFamilyIndex=family;
    checked(vkCreateCommandPool(v.device,&cp,nullptr,&v.commands),"vkCreateCommandPool");
    auto cballoc=vk<VkCommandBufferAllocateInfo>(VK_STRUCTURE_TYPE_COMMAND_BUFFER_ALLOCATE_INFO);
    cballoc.commandPool=v.commands;cballoc.level=VK_COMMAND_BUFFER_LEVEL_PRIMARY;cballoc.commandBufferCount=1;
    checked(vkAllocateCommandBuffers(v.device,&cballoc,&cb),"vkAllocateCommandBuffers");
    auto query=vk<VkQueryPoolCreateInfo>(VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO);
    query.queryType=VK_QUERY_TYPE_OCCLUSION;query.queryCount=1;
    checked(vkCreateQueryPool(v.device,&query,nullptr,&v.query),"vkCreateQueryPool");
    if(features.pipelineStatisticsQuery) {
      auto statistics=vk<VkQueryPoolCreateInfo>(VK_STRUCTURE_TYPE_QUERY_POOL_CREATE_INFO);
      statistics.queryType=VK_QUERY_TYPE_PIPELINE_STATISTICS;statistics.queryCount=1;
      statistics.pipelineStatistics=VK_QUERY_PIPELINE_STATISTIC_INPUT_ASSEMBLY_VERTICES_BIT |
        VK_QUERY_PIPELINE_STATISTIC_INPUT_ASSEMBLY_PRIMITIVES_BIT | VK_QUERY_PIPELINE_STATISTIC_VERTEX_SHADER_INVOCATIONS_BIT |
        VK_QUERY_PIPELINE_STATISTIC_CLIPPING_INVOCATIONS_BIT | VK_QUERY_PIPELINE_STATISTIC_CLIPPING_PRIMITIVES_BIT |
        VK_QUERY_PIPELINE_STATISTIC_FRAGMENT_SHADER_INVOCATIONS_BIT;
      const auto rc=vkCreateQueryPool(v.device,&statistics,nullptr,&v.statistics);
      if(rc!=VK_SUCCESS) {v.statistics=nullptr;std::fprintf(stderr,"MAXWELL_PIPELINE_STATS_UNAVAILABLE create=%d\n",int(rc));}
    }
  }
  auto begin=vk<VkCommandBufferBeginInfo>(VK_STRUCTURE_TYPE_COMMAND_BUFFER_BEGIN_INFO);
  begin.flags=VK_COMMAND_BUFFER_USAGE_ONE_TIME_SUBMIT_BIT;
  checked(vkBeginCommandBuffer(cb,&begin),"vkBeginCommandBuffer");
  vkCmdResetQueryPool(cb,v.query,0,1);
  if(v.statistics)vkCmdResetQueryPool(cb,v.statistics,0,1);
  auto host=vk<VkMemoryBarrier>(VK_STRUCTURE_TYPE_MEMORY_BARRIER);
  host.srcAccessMask=VK_ACCESS_HOST_WRITE_BIT;
  host.dstAccessMask=VK_ACCESS_TRANSFER_READ_BIT|VK_ACCESS_VERTEX_ATTRIBUTE_READ_BIT|VK_ACCESS_UNIFORM_READ_BIT;
  if(indexed)host.dstAccessMask|=VK_ACCESS_INDEX_READ_BIT;
  vkCmdPipelineBarrier(cb,VK_PIPELINE_STAGE_HOST_BIT,VK_PIPELINE_STAGE_TRANSFER_BIT|VK_PIPELINE_STAGE_VERTEX_INPUT_BIT|
                       VK_PIPELINE_STAGE_VERTEX_SHADER_BIT|VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT,0,1,&host,0,nullptr,0,nullptr);
  auto prepare=[&](const Image &im,VkImageAspectFlags aspect) {
    transition(cb,im,aspect,VK_IMAGE_LAYOUT_UNDEFINED,VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,
               VK_PIPELINE_STAGE_TOP_OF_PIPE_BIT,VK_PIPELINE_STAGE_TRANSFER_BIT,0,VK_ACCESS_TRANSFER_WRITE_BIT);
  };
  constexpr std::array<unsigned,4> texture_offsets{3,8,10,11};
  for(size_t i=0;i<textures.size();++i) {
    const auto &t=textures[i];
    if(!t.needs_upload())continue;
    prepare(*t.image,color);
    const auto copy=region(offsets[texture_offsets[i]],t.width,t.height,color);
    vkCmdCopyBufferToImage(cb,v.upload.handle,t.image->handle,VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,1,&copy);
    transition(cb,*t.image,color,VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,VK_IMAGE_LAYOUT_SHADER_READ_ONLY_OPTIMAL,
      VK_PIPELINE_STAGE_TRANSFER_BIT,VK_PIPELINE_STAGE_FRAGMENT_SHADER_BIT,VK_ACCESS_TRANSFER_WRITE_BIT,VK_ACCESS_SHADER_READ_BIT);
  }
  if(mrt && !resident_color2)prepare(v.color2,color);
  if(!resident_color)prepare(v.color,color);
  if(has_depth)prepare(v.depth,depth|stencil);
  const auto rc=region(offsets[4],in.width,in.height,color);
  const VkBufferImageCopy zc[]={region(offsets[5],in.depth_width,in.depth_height,depth),
                                region(offsets[6],in.depth_width,in.depth_height,stencil)};
  const auto initialize_color=[&](const Image &image,const VkBufferImageCopy &copy,const std::optional<std::array<float,4>> &clear){
    if(clear){VkClearColorValue value{};std::copy(clear->begin(),clear->end(),value.float32);
      const VkImageSubresourceRange range{color,0,1,0,1};
      vkCmdClearColorImage(cb,image.handle,VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,&value,1,&range);
    }else vkCmdCopyBufferToImage(cb,v.upload.handle,image.handle,VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,1,&copy);
  };
  if(!resident_color)initialize_color(v.color,rc,clear0);
  if(mrt && !resident_color2)initialize_color(v.color2,region(offsets[12],in.width,in.height,color),clear2);
  if(has_depth){
    if(clearz){const VkClearDepthStencilValue value{clearz->depth,clearz->stencil};
      const VkImageSubresourceRange range{depth|stencil,0,1,0,1};
      vkCmdClearDepthStencilImage(cb,v.depth.handle,VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,&value,1,&range);
    }else vkCmdCopyBufferToImage(cb,v.upload.handle,v.depth.handle,VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,2,zc);
  }
  const auto load_attachment=[&](const Image &image,bool resident) {
    const auto from=resident?VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL:VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL;
    const VkPipelineStageFlags stages=VK_PIPELINE_STAGE_TRANSFER_BIT|
      (resident?VkPipelineStageFlags(VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT):0u);
    const VkAccessFlags access=resident?(VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT|VK_ACCESS_TRANSFER_READ_BIT):
      VK_ACCESS_TRANSFER_WRITE_BIT;
    transition(cb,image,color,from,VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,stages,
      VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,access,
      VK_ACCESS_COLOR_ATTACHMENT_READ_BIT|VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT);
  };
  load_attachment(v.color,resident_color);
  if(mrt)load_attachment(v.color2,resident_color2);
  if(has_depth)transition(cb,v.depth,depth|stencil,VK_IMAGE_LAYOUT_TRANSFER_DST_OPTIMAL,VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,
             VK_PIPELINE_STAGE_TRANSFER_BIT,VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT|VK_PIPELINE_STAGE_LATE_FRAGMENT_TESTS_BIT,
             VK_ACCESS_TRANSFER_WRITE_BIT,VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_READ_BIT|
             (in.zeta_write()?VkAccessFlags(VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT):VkAccessFlags(0)));
  auto rp=vk<VkRenderPassBeginInfo>(VK_STRUCTURE_TYPE_RENDER_PASS_BEGIN_INFO);
  rp.framebuffer=v.framebuffer;rp.renderPass=v.pass;rp.renderArea={{0,0},{in.width,in.height}};
  vkCmdBeginRenderPass(cb,&rp,VK_SUBPASS_CONTENTS_INLINE);
  vkCmdBindPipeline(cb,VK_PIPELINE_BIND_POINT_GRAPHICS,v.pipeline);
  vkCmdBindDescriptorSets(cb,VK_PIPELINE_BIND_POINT_GRAPHICS,v.layout,0,3,bindings.data(),0,nullptr);
  vkCmdBindVertexBuffers(cb,0,1,&v.upload.handle,offsets.data());
  vkCmdBeginQuery(cb,v.query,0,features.occlusionQueryPrecise?VK_QUERY_CONTROL_PRECISE_BIT:0);
  if(v.statistics)vkCmdBeginQuery(cb,v.statistics,0,0);
  if(indexed) {
    vkCmdBindIndexBuffer(cb,v.upload.handle,offsets[7],VK_INDEX_TYPE_UINT16);
    vkCmdDrawIndexed(cb,in.count,1,0,0,0);
  } else {
    vkCmdDraw(cb,in.count,1,in.first,0);
  }
  if(v.statistics)vkCmdEndQuery(cb,v.statistics,0);
  vkCmdEndQuery(cb,v.query,0);
  vkCmdEndRenderPass(cb);
  // nvn_draw.cpp::linear_targets_write_back, P5R MIT. O destino é
  // TRANSFER_DST e permanece host-owned até a publicação no journal.
  transition(cb,v.color,color,VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
             VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,VK_PIPELINE_STAGE_TRANSFER_BIT,
             VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT,VK_ACCESS_TRANSFER_READ_BIT);
  const auto rb=region(0,in.width,in.height,color);
  if(read0)vkCmdCopyImageToBuffer(cb,v.color.handle,VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,v.download.handle,1,&rb);
  if(mrt) {
    transition(cb,v.color2,color,VK_IMAGE_LAYOUT_COLOR_ATTACHMENT_OPTIMAL,VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
      VK_PIPELINE_STAGE_COLOR_ATTACHMENT_OUTPUT_BIT,VK_PIPELINE_STAGE_TRANSFER_BIT,VK_ACCESS_COLOR_ATTACHMENT_WRITE_BIT,VK_ACCESS_TRANSFER_READ_BIT);
    const auto copy=region(color2_download,in.width,in.height,color);
    if(read2)vkCmdCopyImageToBuffer(cb,v.color2.handle,VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,v.download.handle,1,&copy);
  }
  if(in.zeta_write()) {
    transition(cb,v.depth,depth|stencil,VK_IMAGE_LAYOUT_DEPTH_STENCIL_ATTACHMENT_OPTIMAL,VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,
               VK_PIPELINE_STAGE_EARLY_FRAGMENT_TESTS_BIT|VK_PIPELINE_STAGE_LATE_FRAGMENT_TESTS_BIT,VK_PIPELINE_STAGE_TRANSFER_BIT,
               VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_WRITE_BIT|VK_ACCESS_DEPTH_STENCIL_ATTACHMENT_READ_BIT,VK_ACCESS_TRANSFER_READ_BIT);
    const VkBufferImageCopy copies[]={region(depth_download,in.depth_width,in.depth_height,depth),
      region(stencil_download,in.depth_width,in.depth_height,stencil)};
    vkCmdCopyImageToBuffer(cb,v.depth.handle,VK_IMAGE_LAYOUT_TRANSFER_SRC_OPTIMAL,v.download.handle,2,copies);
  }
  host.srcAccessMask=VK_ACCESS_TRANSFER_WRITE_BIT;host.dstAccessMask=VK_ACCESS_HOST_READ_BIT;
  vkCmdPipelineBarrier(cb,VK_PIPELINE_STAGE_TRANSFER_BIT,VK_PIPELINE_STAGE_HOST_BIT,0,1,&host,0,nullptr,0,nullptr);
  checked(vkEndCommandBuffer(cb),"vkEndCommandBuffer");
  if(!v.fence) {
    const auto fcinfo=vk<VkFenceCreateInfo>(VK_STRUCTURE_TYPE_FENCE_CREATE_INFO);
    checked(vkCreateFence(v.device,&fcinfo,nullptr,&v.fence),"vkCreateFence");
  } else checked(vkResetFences(v.device,1,&v.fence),"draw reset retired fence");
  auto submit=vk<VkSubmitInfo>(VK_STRUCTURE_TYPE_SUBMIT_INFO);
  submit.commandBufferCount=1;submit.pCommandBuffers=&cb;
  const auto submit_started=profile?Clock::now():Clock::time_point{};
  const auto submitted=vkQueueSubmit(v.queue,1,&submit,v.fence);
  if(submitted==VK_ERROR_DEVICE_LOST)quarantined=true;
  checked(submitted,"vkQueueSubmit");
  std::fprintf(stderr,"MAXWELL_VK_SUBMIT first=%u count=%u indexed=%d additive_destination=%d\n",
               in.first,in.count,int(indexed),int(in.additive_destination));
  const auto wait=vkWaitForFences(v.device,1,&v.fence,VK_TRUE,5000000000ull);
  if(wait!=VK_SUCCESS && wait!=VK_ERROR_DEVICE_LOST) {
    // Não destrua memória em uso. Uma única quarentena por processo.
    quarantined=true;
    (void)lifetime.release();
    (void)owner.release(); // Device and in-flight resources must remain alive.
  }
  if(wait==VK_ERROR_DEVICE_LOST)quarantined=true;
  checked(wait,"vkWaitForFences");
  const auto retired=profile?Clock::now():Clock::time_point{};
  ++ctx.draws;
  std::fprintf(stderr,"NVN_VK_CONTEXT_DRAW persistent=%d completed=%llu\n",int(persistent),(unsigned long long)ctx.draws);
  std::fprintf(stderr,"MAXWELL_VK_FENCE_DONE\n");
  mapped.memory=v.download.memory;
  if(download_size && !v.download.coherent)checked(vkInvalidateMappedMemoryRanges(v.device,1,&mapped),"vkInvalidateMappedMemoryRanges");
  VulkanDrawOutput result{};
  result.precise=features.occlusionQueryPrecise;
  checked(vkGetQueryPoolResults(v.device,v.query,0,1,sizeof result.samples,&result.samples,sizeof result.samples,
                                VK_QUERY_RESULT_64_BIT),"vkGetQueryPoolResults");
  if(v.statistics) {
    std::array<uint64_t,6> counters{};
    const auto rc=vkGetQueryPoolResults(v.device,v.statistics,0,1,sizeof counters,counters.data(),sizeof counters,VK_QUERY_RESULT_64_BIT);
    if(rc==VK_SUCCESS)std::fprintf(stderr,"MAXWELL_PIPELINE_STATS ordinal=%llu ia_vertices=%llu ia_primitives=%llu vs=%llu clip_in=%llu clip_out=%llu fs=%llu samples=%llu\n",
      (unsigned long long)ctx.draws,(unsigned long long)counters[0],(unsigned long long)counters[1],(unsigned long long)counters[2],
      (unsigned long long)counters[3],(unsigned long long)counters[4],(unsigned long long)counters[5],(unsigned long long)result.samples);
    else std::fprintf(stderr,"MAXWELL_PIPELINE_STATS_UNAVAILABLE read=%d\n",int(rc));
  }
  const auto *bytes=static_cast<const uint8_t *>(v.download.mapped);
  // A zero RGBA8 write mask preserves the exact loaded UNORM bytes. Still
  // execute the draw, actual occlusion query and all Zeta/MRT effects.
  if(read0)result.color.assign(bytes,bytes+color2_download);else result.color=in.color;
  if(mrt){if(read2)result.color2.assign(bytes+color2_download,bytes+depth_download);else result.color2=in.color2;}
  if(in.zeta_write()) {
    result.depth.assign(bytes+depth_download,bytes+stencil_download);
    result.stencil.assign(bytes+stencil_download,bytes+download_size);
    std::fprintf(stderr,"MAXWELL_VK_DEPTH_READBACK depth_bytes=%zu stencil_bytes=%zu compare=%u\n",
      result.depth.size(),result.stencil.size(),in.depth_compare);
    if(in.stencil_test)
      std::fprintf(stderr,"MAXWELL_VK_STENCIL_READBACK write_mask=%02x front_pass=%u back_pass=%u clockwise=%u\n",
        unsigned(in.stencil_test->write_mask()),in.stencil_test->faces[0].pass,
        in.stencil_test->faces[1].pass,unsigned(in.stencil_test->clockwise));
  }
  std::fprintf(stderr,"MAXWELL_VK_READBACK bytes=%zu samples=%llu precise=%d upload_coherent=%d readback_coherent=%d\n",
               result.color.size(),static_cast<unsigned long long>(result.samples),int(result.precise),
               int(v.upload.coherent),int(v.download.coherent));
  if(profile) {
    const auto us=[](Clock::duration elapsed){return static_cast<long long>(
      std::chrono::duration_cast<std::chrono::microseconds>(elapsed).count());};
    size_t resident_bytes=0;
    for(const auto &t:textures)resident_bytes+=t.matched_bytes.size();
    std::fprintf(stderr,"MAXWELL_VK_COST ordinal=%llu width=%u height=%u lock_us=%lld setup_us=%lld record_us=%lld submit_wait_us=%lld readback_us=%lld upload_bytes=%llu readback_bytes=%llu upload_reused=%u download_reused=%u resident_texture_bytes=%zu resident_color_bytes=%zu pipeline_hit=%u commands_reused=%u attachments_reused=%u descriptors_reused=%u clear_upload_saved=%zu readback_saved=%zu\n",
      static_cast<unsigned long long>(draw_ordinal),in.width,in.height,us(admitted-entered),us(pipeline_ready-admitted),
      us(submit_started-pipeline_ready),us(retired-submit_started),us(Clock::now()-retired),
      static_cast<unsigned long long>(size),static_cast<unsigned long long>(download_size),
      unsigned(upload_reused),unsigned(download_reused),resident_bytes,
      (resident_color?in.color.size():0)+(resident_color2?in.color2.size():0),unsigned(pipeline_hit),unsigned(commands_reused),attachments_reused,unsigned(descriptors_reused),clear_saved,read_saved);
  }
  if(persistent) {
    const auto retire=[&](Buffer &slot,Buffer &buffer) {
      if(buffer.capacity>staging_cache_limit)return;
      slot.release(v.device);
      slot=std::exchange(buffer,{});
    };
    retire(ctx.retired_upload,v.upload);
    retire(ctx.retired_download,v.download);
  }
  if(retain_textures)for(auto &t:textures) {
    if(!t.image || t.bytes.size()+t.image->allocation_size>texture_budget)continue;
    try {
      if(t.matched_bytes.empty())t.matched_bytes.assign(t.bytes.begin(),t.bytes.end());
      ctx.retired_textures.push_front({t.width,t.height,t.view,std::move(t.matched_bytes),{}});
    } catch(const std::bad_alloc &) {continue;}
    auto &saved=ctx.retired_textures.front();
    saved.image=std::exchange(*t.image,{});
    ctx.retired_texture_bytes+=saved.charge();
    while(ctx.retired_texture_bytes>texture_budget || ctx.retired_textures.size()>12) {
      auto &old=ctx.retired_textures.back();
      ctx.retired_texture_bytes-=old.charge();
      old.image.release(v.device);
      ctx.retired_textures.pop_back();
    }
  }
  if(cache_pipelines && !ctx.retired_commands.pool) {
    ctx.retired_commands={std::exchange(v.commands,nullptr),cb,std::exchange(v.fence,nullptr),
      std::exchange(v.query,nullptr),std::exchange(v.statistics,nullptr)};
  }
  // Aposentar somente depois de fence e readback. Layouts e render pass
  // recriados pelo mesmo estado são compatíveis; não reter descriptors mutáveis.
  if(!pipeline_key.empty()) {
    try {
      ctx.retired_pipelines.push_front({std::move(pipeline_key),nullptr});
      ctx.retired_pipelines.front().pipeline=std::exchange(v.pipeline,nullptr);
      while(ctx.retired_pipelines.size()>32) {
        vkDestroyPipeline(v.device,ctx.retired_pipelines.back().pipeline,nullptr);
        ctx.retired_pipelines.pop_back();
      }
    } catch(const std::bad_alloc &) {} // DrawObjects ainda é dono se inserção falhar.
    if(ctx.draws<=8 || ctx.draws%64==0)
      std::fprintf(stderr,"NS4_NATIVE_PIPELINE_CACHE draws=%llu hits=%llu misses=%llu entries=%zu\n",
        (unsigned long long)ctx.draws,(unsigned long long)ctx.pipeline_hits,
        (unsigned long long)ctx.pipeline_misses,ctx.retired_pipelines.size());
  }
  // A fence e o readback aprovados identificam a imagem que já carrega
  // os bytes do próximo LOAD. Um clear ou alias CPU diferente não dá hit.
  if(retain_colors) {
    const auto retain_color=[&](unsigned slot,Image &image,VkFormat format,const std::vector<uint8_t> &bytes) {
      constexpr size_t slot_budget=8u*1024u*1024u;
      if(image.allocation_size+bytes.size()>slot_budget)return;
      auto &saved=ctx.retired_colors[slot];
      try {saved.bytes=bytes;} catch(const std::bad_alloc &) {return;}
      saved.image.release(v.device);
      saved.image=std::exchange(image,{});
      saved.width=in.width;
      saved.height=in.height;
      saved.format=format;
    };
    retain_color(0,v.color,rgba,result.color);
    if(mrt)retain_color(1,v.color2,rgba2,result.color2);
  }
  // Only after successful fence and readback. No content is trusted on take:
  // UNDEFINED + complete copy/clear. Bounded 24 MiB for all three slots.
  if(transfer_fast){
    const auto retire_attachment=[&](unsigned slot,Image &image,uint32_t w,uint32_t h,VkFormat format,VkImageUsageFlags usage){
      if(!image.handle || image.allocation_size>8u*1024u*1024u)return;
      auto &saved=ctx.retired_attachments[slot];saved.image.release(v.device);
      saved={w,h,format,usage,std::exchange(image,{})};
    };
    // Destroy framebuffer referencing these views before transferring ownership.
    vkDestroyFramebuffer(v.device,v.framebuffer,nullptr);v.framebuffer=nullptr;
    retire_attachment(0,v.color,in.width,in.height,rgba,color_usage);
    if(mrt)retire_attachment(1,v.color2,in.width,in.height,rgba2,color_usage);
    if(has_depth)retire_attachment(2,v.depth,in.depth_width,in.depth_height,z24,depth_usage);
    if(!ctx.retired_descriptors)ctx.retired_descriptors=std::exchange(v.descriptors,nullptr);
  }
  return result;
}
} // namespace ns4::nce
