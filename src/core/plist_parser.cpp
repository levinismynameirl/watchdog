/**
 * CYBERSPEC WATCHDOG - Plist Parser Implementation
 */

#include "watchdog/utils.hpp"
#include <CoreFoundation/CoreFoundation.h>
#include <fstream>
#include <sstream>

namespace watchdog::utils {

// -----------------------------------------------------------------------------
// PlistValue Methods
// -----------------------------------------------------------------------------

bool PlistValue::is_bool() const {
    return std::holds_alternative<bool>(value);
}

bool PlistValue::is_int() const {
    return std::holds_alternative<int64_t>(value);
}

bool PlistValue::is_double() const {
    return std::holds_alternative<double>(value);
}

bool PlistValue::is_string() const {
    return std::holds_alternative<std::string>(value);
}

bool PlistValue::is_array() const {
    return std::holds_alternative<PlistArray>(value);
}

bool PlistValue::is_dict() const {
    return std::holds_alternative<PlistDict>(value);
}

bool PlistValue::as_bool(bool default_val) const {
    if (auto* v = std::get_if<bool>(&value)) {
        return *v;
    }
    return default_val;
}

int64_t PlistValue::as_int(int64_t default_val) const {
    if (auto* v = std::get_if<int64_t>(&value)) {
        return *v;
    }
    return default_val;
}

double PlistValue::as_double(double default_val) const {
    if (auto* v = std::get_if<double>(&value)) {
        return *v;
    }
    return default_val;
}

std::string PlistValue::as_string(const std::string& default_val) const {
    if (auto* v = std::get_if<std::string>(&value)) {
        return *v;
    }
    return default_val;
}

PlistArray PlistValue::as_array() const {
    if (auto* v = std::get_if<PlistArray>(&value)) {
        return *v;
    }
    return {};
}

PlistDict PlistValue::as_dict() const {
    if (auto* v = std::get_if<PlistDict>(&value)) {
        return *v;
    }
    return {};
}

// -----------------------------------------------------------------------------
// CoreFoundation to PlistValue Conversion
// -----------------------------------------------------------------------------

static std::shared_ptr<PlistValue> cf_to_plist_value(CFTypeRef cf_value);

static std::shared_ptr<PlistValue> cf_string_to_value(CFStringRef cf_str) {
    auto pv = std::make_shared<PlistValue>();
    
    CFIndex length = CFStringGetLength(cf_str);
    CFIndex max_size = CFStringGetMaximumSizeForEncoding(length, kCFStringEncodingUTF8) + 1;
    
    std::vector<char> buffer(max_size);
    if (CFStringGetCString(cf_str, buffer.data(), max_size, kCFStringEncodingUTF8)) {
        pv->value = std::string(buffer.data());
    } else {
        pv->value = std::string();
    }
    
    return pv;
}

static std::shared_ptr<PlistValue> cf_number_to_value(CFNumberRef cf_num) {
    auto pv = std::make_shared<PlistValue>();
    
    if (CFNumberIsFloatType(cf_num)) {
        double val = 0;
        CFNumberGetValue(cf_num, kCFNumberDoubleType, &val);
        pv->value = val;
    } else {
        int64_t val = 0;
        CFNumberGetValue(cf_num, kCFNumberSInt64Type, &val);
        pv->value = val;
    }
    
    return pv;
}

static std::shared_ptr<PlistValue> cf_array_to_value(CFArrayRef cf_array) {
    auto pv = std::make_shared<PlistValue>();
    PlistArray arr;
    
    CFIndex count = CFArrayGetCount(cf_array);
    for (CFIndex i = 0; i < count; ++i) {
        CFTypeRef item = CFArrayGetValueAtIndex(cf_array, i);
        auto item_value = cf_to_plist_value(item);
        if (item_value) {
            arr.push_back(item_value);
        }
    }
    
    pv->value = arr;
    return pv;
}

static std::shared_ptr<PlistValue> cf_dict_to_value(CFDictionaryRef cf_dict) {
    auto pv = std::make_shared<PlistValue>();
    PlistDict dict;
    
    CFIndex count = CFDictionaryGetCount(cf_dict);
    std::vector<const void*> keys(count);
    std::vector<const void*> values(count);
    
    CFDictionaryGetKeysAndValues(cf_dict, keys.data(), values.data());
    
    for (CFIndex i = 0; i < count; ++i) {
        if (CFGetTypeID(keys[i]) != CFStringGetTypeID()) {
            continue;
        }
        
        CFStringRef cf_key = static_cast<CFStringRef>(keys[i]);
        auto key_value = cf_string_to_value(cf_key);
        std::string key = key_value->as_string();
        
        auto value = cf_to_plist_value(static_cast<CFTypeRef>(values[i]));
        if (value) {
            dict[key] = value;
        }
    }
    
    pv->value = dict;
    return pv;
}

static std::shared_ptr<PlistValue> cf_to_plist_value(CFTypeRef cf_value) {
    if (!cf_value) {
        return nullptr;
    }
    
    CFTypeID type_id = CFGetTypeID(cf_value);
    
    if (type_id == CFStringGetTypeID()) {
        return cf_string_to_value(static_cast<CFStringRef>(cf_value));
    }
    if (type_id == CFNumberGetTypeID()) {
        return cf_number_to_value(static_cast<CFNumberRef>(cf_value));
    }
    if (type_id == CFBooleanGetTypeID()) {
        auto pv = std::make_shared<PlistValue>();
        pv->value = CFBooleanGetValue(static_cast<CFBooleanRef>(cf_value));
        return pv;
    }
    if (type_id == CFArrayGetTypeID()) {
        return cf_array_to_value(static_cast<CFArrayRef>(cf_value));
    }
    if (type_id == CFDictionaryGetTypeID()) {
        return cf_dict_to_value(static_cast<CFDictionaryRef>(cf_value));
    }
    if (type_id == CFDataGetTypeID()) {
        // Convert data to hex string
        CFDataRef cf_data = static_cast<CFDataRef>(cf_value);
        CFIndex length = CFDataGetLength(cf_data);
        const UInt8* bytes = CFDataGetBytePtr(cf_data);
        
        std::ostringstream oss;
        for (CFIndex i = 0; i < length; ++i) {
            oss << std::hex << std::setfill('0') << std::setw(2) 
                << static_cast<int>(bytes[i]);
        }
        
        auto pv = std::make_shared<PlistValue>();
        pv->value = oss.str();
        return pv;
    }
    
    return nullptr;
}

// -----------------------------------------------------------------------------
// Plist Parsing
// -----------------------------------------------------------------------------

std::optional<PlistDict> parse_plist_file(const std::string& path) {
    CFURLRef url = CFURLCreateFromFileSystemRepresentation(
        kCFAllocatorDefault,
        reinterpret_cast<const UInt8*>(path.c_str()),
        path.length(),
        false
    );
    
    if (!url) {
        return std::nullopt;
    }
    
    CFReadStreamRef stream = CFReadStreamCreateWithFile(kCFAllocatorDefault, url);
    CFRelease(url);
    
    if (!stream) {
        return std::nullopt;
    }
    
    if (!CFReadStreamOpen(stream)) {
        CFRelease(stream);
        return std::nullopt;
    }
    
    CFErrorRef error = nullptr;
    CFPropertyListRef plist = CFPropertyListCreateWithStream(
        kCFAllocatorDefault,
        stream,
        0,
        kCFPropertyListImmutable,
        nullptr,
        &error
    );
    
    CFReadStreamClose(stream);
    CFRelease(stream);
    
    if (error) {
        CFRelease(error);
    }
    
    if (!plist) {
        return std::nullopt;
    }
    
    if (CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
        CFRelease(plist);
        return std::nullopt;
    }
    
    auto result = cf_dict_to_value(static_cast<CFDictionaryRef>(plist));
    CFRelease(plist);
    
    if (result && result->is_dict()) {
        return result->as_dict();
    }
    
    return std::nullopt;
}

std::optional<PlistDict> parse_plist_string(const std::string& content) {
    CFDataRef data = CFDataCreate(
        kCFAllocatorDefault,
        reinterpret_cast<const UInt8*>(content.data()),
        content.size()
    );
    
    if (!data) {
        return std::nullopt;
    }
    
    CFErrorRef error = nullptr;
    CFPropertyListRef plist = CFPropertyListCreateWithData(
        kCFAllocatorDefault,
        data,
        kCFPropertyListImmutable,
        nullptr,
        &error
    );
    
    CFRelease(data);
    
    if (error) {
        CFRelease(error);
    }
    
    if (!plist) {
        return std::nullopt;
    }
    
    if (CFGetTypeID(plist) != CFDictionaryGetTypeID()) {
        CFRelease(plist);
        return std::nullopt;
    }
    
    auto result = cf_dict_to_value(static_cast<CFDictionaryRef>(plist));
    CFRelease(plist);
    
    if (result && result->is_dict()) {
        return result->as_dict();
    }
    
    return std::nullopt;
}

} // namespace watchdog::utils
